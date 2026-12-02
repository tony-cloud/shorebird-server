package handlers

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"time"

	"github.com/shorebird-server/internal/db"
	v3 "github.com/shorebird-server/internal/selection/v3"
	"github.com/shorebird-server/internal/storage"
)

func randomBytes(n int) []byte { b := make([]byte, n); _, e := rand.Read(b); stop(e); return b }
func (o *operation) master() []byte {
	m, e := base64.StdEncoding.Strict().DecodeString(o.cfg.NativeMaster)
	need(e == nil && len(m) == 32, "key_unavailable")
	return m
}

type deviceSelection struct {
	head, grant, statement, delivery obj
	authority                        *v3.Authority
	signed                           *v3.Signed
	nativeLimit                      int64
}

func (o *operation) snapshot(tx *db.AuthorityTx, q obj) deviceSelection {
	head, a := o.authority(tx, true)
	id := get(v3.TargetForRequest(q, a))
	active := o.active(tx, a, id)
	client := val(q, "client_id_hash")
	scope := identity(id, client)
	g := o.record(tx, "v3_assignments", scope)
	if !active {
		var ever bool
		e := tx.Row(`SELECT ever_active FROM v3_platforms WHERE release_id=$1 AND platform=$2`, o.release.ID, a.Targets[id]["platform"]).Scan(&ever)
		if !db.NoRow(e) {
			stop(e)
		}
		need(ever && g != nil, "scope_mismatch")
	}
	if g == nil {
		g = issuedGrant(a, id, client, val(q, "channel"), "1", "initial-free", dec(time.Now().Unix()))
		o.storeRecord(tx, "v3_assignments", scope, g)
	} else {
		g = o.refreshGrant(tx, a, g)
	}
	need(g["descriptor"].(obj)["channel"] == q["channel"], "scope_mismatch")
	get(v3.Epoch(g, q["prior"].(obj)))
	p := deviceSelection{head: head, grant: g, authority: a, nativeLimit: num(o.target(tx, id)["native_limit"])}
	if g["statement_sha256"] != nil {
		p.statement, p.signed = o.approved(tx, a, id, g["descriptor"].(obj)["target"].(obj)["patch_number"])
		need(p.signed.Digest == g["statement_sha256"], "artifact_unapproved")
		p.delivery = o.record(tx, "v3_deliveries", v3.GrantDigest(g))
	}
	return p
}
func (o *operation) makeDelivery(p deviceSelection) (wire, record obj) {
	if p.signed == nil {
		return nil, nil
	}
	s := p.signed.Payload
	t := s["transport"].(obj)
	n := num(t["size"])
	key := storage.ImmutableName("transports", val(t, "sha256"))
	existing := p.delivery
	// Read immutable content once before generating a URL or encrypting it.
	r := readStored(o.r.Context(), o.svc.storage, key, n)
	raw := func() []byte { defer r.Close(); return get(io.ReadAll(io.LimitReader(r, n+1))) }()
	need(int64(len(raw)) == n && v3.Hash(raw) == t["sha256"], "artifact_unapproved")
	record = obj{"key": key, "wire": t, "encryption": nil}
	if s["runtime_profile"] == "native-aot" {
		if existing != nil {
			record = readObj(data(existing))
			b := record["wire"].(obj)
			size := num(b["size"])
			ciphertext := readStored(o.r.Context(), o.svc.storage, val(record, "key"), size)
			defer ciphertext.Close()
			sum := sha256.New()
			length := get(io.Copy(sum, io.LimitReader(ciphertext, size+1)))
			need(length == size && hex.EncodeToString(sum.Sum(nil)) == b["sha256"], "artifact_unapproved")
		} else {
			dn := base64.RawURLEncoding.EncodeToString(randomBytes(16))
			aad := v3.DeliveryAAD(p.grant, s, dn)
			master := o.master()
			secret, nonce, id := v3.DeriveNative(master, aad)
			clear(master)
			defer clear(secret)
			block := get(aes.NewCipher(secret))
			gcm := get(cipher.NewGCM(block))
			ciphertext := gcm.Seal(nil, nonce, raw, aad)
			h := v3.Hash(ciphertext)
			key = storage.ImmutableName("deliveries", h)
			store, ok := o.svc.storage.(storage.ImmutableStore)
			need(ok, "storage_unavailable")
			stop(store.PutImmutable(o.r.Context(), key, bytes.NewReader(ciphertext), int64(len(ciphertext)), h))
			enc := base64.RawURLEncoding.EncodeToString
			record = obj{"key": key, "wire": obj{"sha256": h, "size": dec(int64(len(ciphertext)))}, "encryption": obj{"algorithm": "AES-256-GCM", "kdf": "HMAC-SHA256", "key_id": enc(id), "nonce": enc(nonce), "delivery_nonce": dn, "aad": enc(aad)}}
		}
	}
	record["online_key_id"] = o.cfg.OnlineKeyID
	key = val(record, "key")
	url := get(o.svc.storage.GeneratePresignedDownloadURL(o.r.Context(), key, false, 15*time.Minute))
	wire = obj{"download_url": url, "wire": record["wire"], "encryption": record["encryption"]}
	return wire, record
}
func (o *operation) check() obj {
	q := o.body["request"].(obj)
	for attempt := 0; attempt < 2; attempt++ {
		var p deviceSelection
		o.tx(func(tx *db.AuthorityTx) { p = o.snapshot(tx, q) })
		wire, record := o.makeDelivery(p)
		issued := time.Now().Unix()
		var delivery any
		if wire != nil {
			delivery = wire
		}
		body := obj{"schema": "open-shorebird.online-selection", "version": 3, "signer_key_id": o.cfg.OnlineKeyID, "issued_at": dec(issued), "request": q, "grant": p.grant, "grant_sha256": v3.GrantDigest(p.grant), "delivery": delivery}
		env := get(o.cfg.sign(o.r.Context(), body))
		get(v3.VerifySelection(env, p.statement, p.authority, q, time.Now().Unix(), p.nativeLimit, true))
		accepted := false
		o.tx(func(tx *db.AuthorityTx) {
			accepted = false
			now := o.snapshot(tx, q)
			if now.authority.Digest != p.authority.Digest || !same(now.grant, p.grant) || !same(now.statement, p.statement) || !same(now.delivery, p.delivery) && !same(now.delivery, record) {
				return
			}
			get(v3.VerifySelection(env, p.statement, now.authority, q, time.Now().Unix(), p.nativeLimit, true))
			if record != nil && !same(now.delivery, record) {
				o.storeRecord(tx, "v3_deliveries", v3.GrantDigest(p.grant), record)
			}
			accepted = true
		})
		if accepted {
			var st any
			if p.statement != nil {
				st = p.statement
			}
			return obj{"version": 3, "trust": p.head["trust"], "delegation": p.head["delegation"], "statement": st, "selection": env}
		}
	}
	stop(v3.Error("authority_conflict"))
	return nil
}

// keyContext obtains every provisioner input from committed state and verified documents.
func (o *operation) keyContext(tx *db.AuthorityTx, c obj) obj {
	_, a := o.authority(tx, true)
	id, client := val(c, "target_id"), val(c, "client_id_hash")
	need(a.Payload["generation"] == c["generation"] && o.active(tx, a, id), "entitlement_denied")
	bind := o.binding(tx, id, client)
	need(bind != nil && bind["installation_key_id"] == c["installation_key_id"], "entitlement_denied")
	result := obj{"principal": bind["principal"], "subject_ref": bind["subject_ref"], "binding_revision": bind["revision"], "entitlement_revision": bind["entitlement_revision"], "public_key": bind["public_key"], "installation_key_id": bind["installation_key_id"], "app_id": o.release.AppID.String(), "release_version": o.release.Version, "target_id": id, "client_id_hash": client, "generation": a.Payload["generation"], "delegation_sha256": a.Digest, "action": c["action"]}
	if c["action"] == "enroll" {
		need((bind["status"] == "pending" || bind["status"] == "active") && c["epoch"] == "0" && c["requested_key_id"] == bind["installation_key_id"], "entitlement_denied")
		return result
	}
	need(bind["status"] == "active", "entitlement_denied")
	g := o.record(tx, "v3_assignments", identity(id, client))
	need(g != nil && g["statement_sha256"] != nil && g["generation"] == c["generation"] && v3.GrantDigest(g) == c["grant_sha256"] && g["installation_key_id"] == bind["installation_key_id"], "entitlement_denied")
	d := g["descriptor"].(obj)
	now := time.Now().Unix()
	need(d["entitlement_revision"] == bind["entitlement_revision"] && d["epoch"] == c["epoch"] && num(d["not_before"]) <= now && (d["offline_valid_until"] == nil || now < num(d["offline_valid_until"])), "entitlement_denied")
	_, s := o.approved(tx, a, id, d["target"].(obj)["patch_number"])
	need(s.Digest == g["statement_sha256"], "entitlement_denied")
	result["statement_sha256"] = s.Digest
	result["artifact_sha256"] = s.Payload["artifact"].(obj)["sha256"]
	result["grant_sha256"] = c["grant_sha256"]
	result["epoch"] = d["epoch"]
	result["requested_key_id"] = c["requested_key_id"]
	issuedDelivery := o.record(tx, "v3_deliveries", v3.GrantDigest(g))
	need(issuedDelivery != nil, "entitlement_denied")
	stop(a.CheckOnlineKey(val(issuedDelivery, "online_key_id"), now))
	if c["action"] == "native-key" {
		need(s.Payload["runtime_profile"] == "native-aot", "entitlement_denied")
		delivery := o.record(tx, "v3_deliveries", v3.GrantDigest(g))
		need(delivery != nil && delivery["encryption"] != nil, "entitlement_denied")
		enc := delivery["encryption"].(obj)
		aad := v3.DeliveryAAD(g, s.Payload, val(enc, "delivery_nonce"))
		need(enc["key_id"] == c["requested_key_id"] && base64.RawURLEncoding.EncodeToString(aad) == enc["aad"], "entitlement_denied")
		result["aad"] = enc["aad"]
	} else {
		need(s.Payload["runtime_profile"] != "native-aot" && s.Payload["artifact_key_id"] == c["requested_key_id"], "entitlement_denied")
	}
	return result
}
func (o *operation) tls() {
	need(o.r.TLS != nil && o.svc.config.Audience == "https://"+o.r.Host, "entitlement_denied")
}
func (o *operation) challenge() obj {
	o.tls()
	c := obj{}
	for k, v := range o.body {
		if k != "version" {
			c[k] = v
		}
	}
	o.tx(func(tx *db.AuthorityTx) {
		auth := o.keyContext(tx, c)
		scope := identity(val(c, "target_id"), val(c, "client_id_hash"))
		now := time.Now().Unix()
		stop(tx.Exec(`DELETE FROM v3_challenges WHERE release_id=$1 AND scope=$2 AND expires<=$3`, o.release.ID, scope, now))
		var live, recent int64
		stop(tx.Row(`SELECT COUNT(*) FROM v3_challenges WHERE release_id=$1 AND scope=$2`, o.release.ID, scope).Scan(&recent))
		stop(tx.Row(`SELECT COUNT(*) FROM v3_challenges WHERE release_id=$1 AND scope=$2 AND NOT consumed`, o.release.ID, scope).Scan(&live))
		need(live < 8 && recent < 32, "challenge_invalid")
		c["audience"] = o.svc.config.Audience
		c["binding_revision"] = auth["binding_revision"]
		c["nonce"] = base64.StdEncoding.EncodeToString(randomBytes(32))
		c["expires_at"] = dec(now + 60)
		get(v3.Parse("challenge", v3.Canonical(c), v3.Device))
		stop(tx.Exec(`INSERT INTO v3_challenges(release_id,digest,scope,expires,document) VALUES($1,$2,$3,$4,$5)`, o.release.ID, v3.Hash(v3.Canonical(c)), scope, now+60, data(obj{"challenge": c, "authorization": auth})))
	})
	return obj{"version": 3, "challenge": c}
}
func (o *operation) consume(tx *db.AuthorityTx, digest string) {
	var id string
	e := tx.Row(`UPDATE v3_challenges SET consumed=TRUE WHERE release_id=$1 AND digest=$2 AND NOT consumed RETURNING digest`, o.release.ID, digest).Scan(&id)
	if db.NoRow(e) {
		stop(v3.Error("challenge_invalid"))
	}
	stop(e)
}
func (o *operation) redeem() obj {
	o.tls()
	c := o.body["challenge"].(obj)
	digest := v3.Hash(v3.Canonical(c))
	var snapshot obj
	var denied error
	validate := func(tx *db.AuthorityTx) obj {
		var raw string
		var consumed bool
		e := tx.Row(`SELECT document,consumed FROM v3_challenges WHERE release_id=$1 AND digest=$2`, o.release.ID, digest).Scan(&raw, &consumed)
		if db.NoRow(e) {
			stop(v3.Error("challenge_invalid"))
		}
		stop(e)
		stored := readObj(raw)
		auth := stored["authorization"].(obj)
		stop(v3.VerifyProof(o.body, stored["challenge"].(obj), val(auth, "public_key"), time.Now().Unix(), consumed))
		var current obj
		e = guarded(func() {
			current = o.keyContext(tx, c)
			need(same(current, auth) && c["audience"] == o.svc.config.Audience && c["binding_revision"] == auth["binding_revision"], "entitlement_denied")
		})
		if e != nil {
			if _, ok := e.(v3.Error); !ok {
				stop(e)
			}
			o.consume(tx, digest)
			denied = v3.Error("entitlement_denied")
			return nil
		}
		return current
	}
	var response obj
	o.tx(func(tx *db.AuthorityTx) {
		denied = nil
		response = nil
		snapshot = validate(tx)
		if denied != nil {
			return
		}
		if c["action"] == "enroll" {
			o.consume(tx, digest)
			id, client := val(c, "target_id"), val(c, "client_id_hash")
			b := o.binding(tx, id, client)
			b["status"] = "active"
			o.storeRecord(tx, "v3_bindings", identity(id, client), b)
			response = obj{"version": 3, "binding_revision": b["revision"], "installation_key_id": b["installation_key_id"]}
		}
	})
	stop(denied)
	if response != nil {
		return response
	}
	var key []byte
	var providerErr error
	if c["action"] == "interpreter-key" {
		fields := obj{}
		for _, k := range []string{"app_id", "release_version", "target_id", "statement_sha256", "artifact_sha256", "entitlement_revision", "installation_key_id", "binding_revision", "requested_key_id", "client_id_hash"} {
			fields[k] = snapshot[k]
		}
		key, providerErr = o.cfg.resolve(o.r.Context(), fields)
	} else {
		aad := get(base64.RawURLEncoding.DecodeString(val(snapshot, "aad")))
		master := o.master()
		var id []byte
		key, _, id = v3.DeriveNative(master, aad)
		clear(master)
		defer clear(key)
		need(base64.RawURLEncoding.EncodeToString(id) == snapshot["requested_key_id"], "key_unavailable")
	}
	defer clear(key)
	o.tx(func(tx *db.AuthorityTx) {
		denied = nil
		current := validate(tx)
		if denied != nil {
			return
		}
		o.consume(tx, digest)
		if !same(current, snapshot) {
			denied = v3.Error("entitlement_denied")
		}
	})
	stop(denied)
	stop(providerErr)
	return obj{"version": 3, "installation_key_id": c["installation_key_id"], "generation": c["generation"], "epoch": c["epoch"], "grant_sha256": c["grant_sha256"], "statement_sha256": snapshot["statement_sha256"], "requested_key_id": c["requested_key_id"], "key": base64.StdEncoding.EncodeToString(key)}
}
