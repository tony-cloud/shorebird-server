package handlers

import (
	"encoding/base64"
	"io"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/shorebird-server/internal/db"
	v3 "github.com/shorebird-server/internal/selection/v3"
	"github.com/shorebird-server/internal/storage"
)

type v3Blob struct {
	id                    string
	source, final, digest string
	size                  int64
}
type admission struct {
	authority *v3.Authority
	doc       obj
	proofs    map[string]obj
	blobs     []v3Blob
	retry     bool
}

func (o *operation) prepare(tx *db.AuthorityTx) admission {
	now := time.Now().Unix()
	r := o.body
	_, prev := o.head(tx, false)
	options := o.opts(now, true)
	options.Previous = prev
	env, trust := r["delegation"].(obj), r["trust"].(obj)
	a := get(v3.VerifyAuthority(env, trust, options))
	rel := a.Payload["release"].(obj)
	need(rel["app_id"] == o.release.AppID.String() && rel["release_version"] == o.release.Version, "scope_mismatch")
	st := admission{authority: a, doc: obj{"trust": trust, "delegation": env}, proofs: map[string]obj{}}
	verified := map[string]bool{}
	draft := map[string]bool{}
	assoc := map[string]obj{}
	retry := prev != nil && prev.Digest == a.Digest
	for _, p := range elems(r["packages"]) {
		id := val(p, "target_id")
		t := a.Targets[id]
		need(t != nil, "scope_mismatch")
		platform := val(t, "platform")
		yaml := get(base64.StdEncoding.DecodeString(val(p, "compiled_yaml")))
		if retry {
			existing := o.target(tx, id)
			need(existing["yaml_digest"] == v3.Hash(yaml), "authority_conflict")
			assoc[id] = obj{"release_artifact_id": existing["release_artifact_id"], "supplement_artifact_id": existing["supplement_artifact_id"]}
			verified[id] = true
			continue
		}
		var ever bool
		e := tx.Row(`SELECT ever_active FROM v3_platforms WHERE release_id=$1 AND platform=$2`, o.release.ID, platform).Scan(&ever)
		if e != nil && !db.NoRow(e) {
			stop(e)
		}
		draft[platform] = !ever
		proof := get(v3.VerifyPackage(yaml, rel, t, options))
		options.Observed = append(options.Observed, proof.Trust)
		for _, pair := range [][2]string{{"primary", "release_artifact_id"}, {"supplement", "supplement_artifact_id"}} {
			b, ok := t[pair[0]].(obj)
			id, exists := p[pair[1]].(string)
			need(ok == exists, "scope_mismatch")
			if !ok {
				continue
			}
			var source, plat, arch, hash string
			var size int64
			e := tx.Row(`SELECT platform,arch,hash,size,storage_key FROM release_artifacts WHERE release_id=$1 AND id=$2`, o.release.ID, num(id)).Scan(&plat, &arch, &hash, &size, &source)
			if db.NoRow(e) {
				stop(v3.Error("scope_mismatch"))
			}
			stop(e)
			need(plat == platform && hash == b["sha256"] && size == num(b["size"]), "scope_mismatch")
			if t["runtime_profile"] == v3.IOSAOTLink {
				need((pair[0] == "primary" && arch == "xcarchive") || (pair[0] == "supplement" && arch == "ios_supplement"), "scope_mismatch")
			}
			st.blobs = append(st.blobs, v3Blob{id, source, storage.ImmutableName("packages", hash), hash, size})
		}
		st.proofs[id] = obj{"release_artifact_id": p["release_artifact_id"], "supplement_artifact_id": p["supplement_artifact_id"], "yaml_digest": v3.Hash(yaml), "build_signer": proof.Manifest["signer_key_id"], "arches": proof.Arches, "native_limit": dec(proof.NativeLimit)}
		verified[id] = true
	}
	st.authority = get(v3.VerifyAuthority(env, trust, options))
	st.retry = get(v3.Registration(st.authority, r, prev, verified, draft, assoc)) == "retry"
	for _, proof := range st.proofs {
		need(!st.authority.Revoked[val(proof, "build_signer")], "signer_revoked")
	}
	return st
}

func reserveAuthoritySigners(tx *db.AuthorityTx, a *v3.Authority) {
	owner := v3.Hash(v3.Canonical(a.Payload["release"]))
	activeKeys := map[string]bool{}
	for _, role := range a.Payload["roles"].(obj) {
		for _, key := range elems(role) {
			activeKeys[val(key, "key_id")] = true
		}
	}
	keys := make([]string, 0, len(a.History))
	for key := range a.History {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		releaseIdentity := ""
		if activeKeys[key] {
			releaseIdentity = owner
		}
		// An empty owner reserves the role and leaves any existing release assignment intact.
		var reserved string
		err := tx.Row(`INSERT INTO v3_signer_reservations(key_id,role,release_identity) VALUES($1,$2,$3)
			ON CONFLICT(key_id) DO UPDATE SET release_identity=CASE
				WHEN v3_signer_reservations.release_identity='' THEN excluded.release_identity
				ELSE v3_signer_reservations.release_identity END
			WHERE v3_signer_reservations.role=excluded.role AND
				(excluded.release_identity='' OR v3_signer_reservations.release_identity='' OR
				 v3_signer_reservations.release_identity=excluded.release_identity)
			RETURNING key_id`, key, a.History[key], releaseIdentity).Scan(&reserved)
		need(!db.NoRow(err), "signer_role")
		stop(err)
	}
}

func (o *operation) promoteBlob(b v3Blob) {
	need(storage.PromoteImmutable(o.r.Context(), o.svc.storage, b.source, b.final, b.size, b.digest) == nil, "artifact_unapproved")
}
func (o *operation) putAuthority() obj {
	var initial admission
	var result obj
	o.tx(func(tx *db.AuthorityTx) {
		result = nil
		initial = o.prepare(tx)
		if initial.retry {
			result = o.editorReply(tx, initial.doc, initial.authority)
		}
	})
	if result != nil {
		return result
	}
	for _, b := range initial.blobs {
		o.promoteBlob(b)
	}
	o.tx(func(tx *db.AuthorityTx) {
		next := o.prepare(tx)
		a := next.authority
		if !next.retry {
			need(slices.Equal(initial.blobs, next.blobs), "authority_conflict")
			reserveAuthoritySigners(tx, a)
			for id, p := range next.proofs {
				t := a.Targets[id]
				stop(tx.Exec(`INSERT INTO v3_targets(release_id,target_id,platform,arch,document) VALUES($1,$2,$3,$4,$5)`, o.release.ID, id, t["platform"], t["arch"], data(p)))
			}
			for _, b := range next.blobs {
				stop(tx.Exec(`UPDATE release_artifacts SET storage_key=$1 WHERE id=$2 AND release_id=$3`, b.final, num(b.id), o.release.ID))
			}
			stop(tx.Exec(`INSERT INTO v3_authorities(release_id,generation,digest,document) VALUES($1,$2,$3,$4)`, o.release.ID, num(a.Payload["generation"]), a.Digest, data(next.doc)))
			o.refreshGrants(tx, a)
		}
		result = o.editorReply(tx, next.doc, a)
	})
	return result
}
func (o *operation) reserve() obj {
	return o.mutation(func(tx *db.AuthorityTx, a *v3.Authority) obj {
		var n, id int64
		stop(tx.Row(`SELECT COALESCE(MAX(number),0)+1 FROM patches WHERE release_id=$1`, o.release.ID).Scan(&n))
		need(n <= 2147483647, "authority_conflict")
		stop(tx.Row(`INSERT INTO patches(release_id,number) VALUES($1,$2) RETURNING id`, o.release.ID, n).Scan(&id))
		stop(tx.Exec(`INSERT INTO v3_patch_status(release_id,patch_id,status) VALUES($1,$2,'draft')`, o.release.ID, id))
		return obj{"patch_id": dec(id), "patch_number": dec(n)}
	})
}
func (o *operation) statement(tx *db.AuthorityTx, a *v3.Authority, env obj, register bool) *v3.Signed {
	// The target ID only selects a trusted bound. Verification compares it to the signed target again.
	raw := get(base64.StdEncoding.DecodeString(val(env, "payload")))
	claim := get(v3.Parse("patch-artifact", raw, v3.Device))
	proof := o.target(tx, val(claim, "target_id"))
	need(!a.Revoked[val(proof, "build_signer")], "signer_revoked")
	s := get(v3.VerifyStatement(env, a, time.Now().Unix(), num(proof["native_limit"]), register, true))
	cap := s.Payload["offline_expires_at"]
	need(cap == nil || time.Now().Unix() < num(cap), "grant_expired")
	return s
}
func (o *operation) patchID() int64 {
	return get(strconv.ParseInt(chi.URLParam(o.r, "patchId"), 10, 64))
}

const patchStagingLifetime = 30 * time.Minute

func (o *operation) findPendingArtifact(tx *db.AuthorityTx, a *v3.Authority) (int64, *v3.Signed, obj) {
	s := o.statement(tx, a, o.body["statement"].(obj), true)
	p := s.Payload
	pid := o.patchID()
	var n int64
	e := tx.Row(`SELECT number FROM patches JOIN v3_patch_status ON patch_id=id WHERE id=$1 AND patches.release_id=$2`, pid, o.release.ID).Scan(&n)
	need(!db.NoRow(e), "scope_mismatch")
	stop(e)
	need(dec(n) == p["patch_number"], "scope_mismatch")
	var id, size int64
	var digest, key string
	var verified bool
	e = tx.Row(`SELECT s.artifact_id,s.digest,pa.storage_key,pa.size,s.verified FROM v3_statements s JOIN patch_artifacts pa ON pa.id=s.artifact_id AND pa.patch_id=s.patch_id WHERE s.release_id=$1 AND s.patch_id=$2 AND s.target_id=$3`, o.release.ID, pid, p["target_id"]).Scan(&id, &digest, &key, &size, &verified)
	if db.NoRow(e) {
		return pid, s, nil
	}
	stop(e)
	need(!verified && digest == s.Digest && dec(size) == p["transport"].(obj)["size"], "artifact_unapproved")
	return pid, s, obj{"artifact_id": dec(id), "statement_sha256": digest, "staging_key": key, "staging_size": dec(size)}
}

func (o *operation) createArtifact() obj {
	rec := o.mutation(func(tx *db.AuthorityTx, a *v3.Authority) obj {
		pid, s, existing := o.findPendingArtifact(tx, a)
		if existing != nil {
			existing["upload_expires"] = dec(time.Now().Add(patchStagingLifetime).Unix())
			return existing
		}
		p := s.Payload
		stage := "staging-v3/patches/" + uuid.NewString()
		blob := p["transport"].(obj)
		var id int64
		stop(tx.Row(`INSERT INTO patch_artifacts(patch_id,arch,platform,hash,size,storage_key) VALUES($1,$2,$3,$4,$5,$6) RETURNING id`, pid, p["arch"], p["platform"], p["artifact"].(obj)["sha256"], num(blob["size"]), stage).Scan(&id))
		stop(tx.Exec(`INSERT INTO v3_statements(release_id,artifact_id,patch_id,target_id,digest,document) VALUES($1,$2,$3,$4,$5,$6)`, o.release.ID, id, pid, p["target_id"], s.Digest, data(o.body["statement"].(obj))))
		return obj{"artifact_id": dec(id), "statement_sha256": s.Digest, "staging_key": stage, "staging_size": blob["size"], "upload_expires": dec(time.Now().Add(patchStagingLifetime).Unix())}
	})
	grants, ok := o.svc.storage.(storage.StagingGrant)
	need(ok, "storage_unavailable")
	expires := num(rec["upload_expires"])
	if expires > time.Now().Unix() {
		rec["upload_url"] = get(grants.StagingURL(val(rec, "staging_key"), expires, num(rec["staging_size"])))
	} else {
		// Renew only the upload grant. The receipt keeps the original registration and deadline.
		o.tx(func(tx *db.AuthorityTx) {
			_, a := o.authority(tx, true)
			need(a.Digest == rec["delegation_sha256"] && a.Payload["generation"] == rec["generation"], "authority_conflict")
			_, _, pending := o.findPendingArtifact(tx, a)
			need(pending != nil, "artifact_unapproved")
			for _, field := range []string{"artifact_id", "statement_sha256", "staging_key", "staging_size"} {
				need(pending[field] == rec[field], "artifact_unapproved")
			}
			rec["upload_url"] = get(grants.StagingURL(val(rec, "staging_key"), time.Now().Add(patchStagingLifetime).Unix(), num(rec["staging_size"])))
		})
	}
	delete(rec, "staging_key")
	delete(rec, "staging_size")
	delete(rec, "upload_expires")
	get(v3.Parse("artifact-create-response", v3.Canonical(rec), v3.Control))
	return rec
}

type stagedStatement struct {
	b        v3Blob
	s        *v3.Signed
	verified bool
}

func (o *operation) staged(tx *db.AuthorityTx, a *v3.Authority) stagedStatement {
	id := chi.URLParam(o.r, "artifactId")
	var env, key string
	var verified bool
	stop(tx.Row(`SELECT v.document,v.verified,pa.storage_key FROM v3_statements v JOIN patch_artifacts pa ON pa.id=v.artifact_id WHERE v.release_id=$1 AND v.patch_id=$2 AND v.artifact_id=$3`, o.release.ID, o.patchID(), num(id)).Scan(&env, &verified, &key))
	s := o.statement(tx, a, readObj(env), false)
	t := s.Payload["transport"].(obj)
	h := val(t, "sha256")
	return stagedStatement{v3Blob{id, key, storage.ImmutableName("transports", h), h, num(t["size"])}, s, verified}
}
func (o *operation) finalize() obj {
	var st stagedStatement
	var original obj
	o.tx(func(tx *db.AuthorityTx) {
		original = nil
		if rec, ok := o.receipt(tx); ok {
			original = rec
			return
		}
		_, a := o.authority(tx, true)
		need(a.Digest == o.body["expected_delegation_sha256"] && a.Payload["generation"] == o.body["expected_generation"], "authority_conflict")
		st = o.staged(tx, a)
	})
	if original != nil {
		return original
	}
	if !st.verified {
		o.promoteBlob(st.b)
		if !v3.UsesNativeTransport(st.s.Payload) {
			r := readStored(o.r.Context(), o.svc.storage, st.b.final, st.b.size)
			defer r.Close()
			raw := get(io.ReadAll(io.LimitReader(r, st.b.size+1)))
			need(int64(len(raw)) == st.b.size && v3.Hash(raw) == st.b.digest, "artifact_unapproved")
			decoded, e := reconstructInterpreterTransport(raw)
			need(e == nil, "artifact_unapproved")
			stop(v3.CheckInterpreter(decoded, st.s.Payload))
		}
	}
	return o.mutation(func(tx *db.AuthorityTx, a *v3.Authority) obj {
		current := o.staged(tx, a)
		need(st.s.Digest == current.s.Digest && st.b == current.b, "artifact_unapproved")
		stop(tx.Exec(`UPDATE v3_statements SET verified=TRUE WHERE artifact_id=$1 AND release_id=$2`, num(st.b.id), o.release.ID))
		return obj{"artifact_id": st.b.id, "statement_sha256": st.s.Digest}
	})
}
