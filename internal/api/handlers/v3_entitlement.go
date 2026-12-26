package handlers

import (
	"math"
	"path"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/selection"
	v3 "github.com/shorebird-server/internal/selection/v3"
)

func identity(target, client string) string { return target + "/" + client }
func (o *operation) record(tx *db.AuthorityTx, table, scope string) obj {
	var raw string
	e := tx.Row("SELECT document FROM "+table+" WHERE release_id=$1 AND scope=$2", o.release.ID, scope).Scan(&raw)
	if db.NoRow(e) {
		return nil
	}
	stop(e)
	return readObj(raw)
}
func (o *operation) storeRecord(tx *db.AuthorityTx, table, scope string, v obj) {
	stop(tx.Exec("INSERT INTO "+table+"(release_id,scope,document) VALUES($1,$2,$3) ON CONFLICT(release_id,scope) DO UPDATE SET document=excluded.document", o.release.ID, scope, data(v)))
}
func (o *operation) active(tx *db.AuthorityTx, a *v3.Authority, id string) bool {
	t := a.Targets[id]
	if t == nil {
		return false
	}
	var active bool
	e := tx.Row(`SELECT active FROM v3_platforms WHERE release_id=$1 AND platform=$2`, o.release.ID, t["platform"]).Scan(&active)
	if db.NoRow(e) {
		return false
	}
	stop(e)
	return active && !a.Revoked[val(o.target(tx, id), "build_signer")]
}
func (o *operation) activate() obj {
	return o.mutation(func(tx *db.AuthorityTx, a *v3.Authority) obj {
		p := val(o.body, "platform")
		active := o.body["status"] == "active"
		if active {
			approved := map[string]bool{}
			all := map[string]bool{}
			for id, t := range a.Targets {
				if t["platform"] != p {
					continue
				}
				proof := o.target(tx, id)
				need(!a.Revoked[val(proof, "build_signer")], "signer_revoked")
				approved[val(t, "arch")] = true
				for _, arch := range proof["arches"].([]any) {
					all[arch.(string)] = true
				}
				for _, pair := range [][2]string{{"primary", "release_artifact_id"}, {"supplement", "supplement_artifact_id"}} {
					if t[pair[0]] == nil {
						continue
					}
					blob := t[pair[0]].(obj)
					var n int
					stop(tx.Row(`SELECT COUNT(*) FROM release_artifacts WHERE id=$1 AND release_id=$2 AND platform=$3 AND hash=$4 AND size=$5 AND storage_key=$6`, num(proof[pair[1]]), o.release.ID, p, blob["sha256"], num(blob["size"]), "immutable-v3/packages/"+val(blob, "sha256")).Scan(&n))
					need(n == 1, "artifact_unapproved")
				}
			}
			given := o.body["arches"].([]any)
			need(len(approved) == len(all) && len(given) == len(approved), "scope_mismatch")
			for _, arch := range given {
				need(approved[arch.(string)] && all[arch.(string)], "scope_mismatch")
			}
		}
		stop(tx.Exec(`INSERT INTO v3_platforms(release_id,platform,ever_active,active) VALUES($1,$2,$3,$3) ON CONFLICT(release_id,platform) DO UPDATE SET ever_active=v3_platforms.ever_active OR excluded.ever_active,active=excluded.active`, o.release.ID, p, active))
		stop(tx.Exec(`INSERT INTO release_platform_statuses(release_id,platform,status) VALUES($1,$2,$3) ON CONFLICT(release_id,platform) DO UPDATE SET status=excluded.status`, o.release.ID, p, o.body["status"]))
		if !active {
			o.refreshGrants(tx, a)
		}
		receipt := obj{"platform": p, "status": o.body["status"], "arches": o.body["arches"]}
		if groups, ok := o.body["patch_groups"].([]any); ok {
			names := make([]string, len(groups))
			for i, name := range groups {
				names[i] = name.(string)
			}
			stop(tx.AttachPatchGroups(names))
			receipt["patch_groups"] = groups
		}
		return receipt
	})
}
func (o *operation) eligibility() obj {
	return o.mutation(func(tx *db.AuthorityTx, a *v3.Authority) obj {
		pid := o.patchID()
		action := val(o.body, "action")
		need(path.Base(o.r.URL.Path) == action, "scope_mismatch")
		var prior string
		stop(tx.Row(`SELECT status FROM v3_patch_status WHERE release_id=$1 AND patch_id=$2`, o.release.ID, pid).Scan(&prior))
		status := "eligible"
		if action == "rollback" {
			status = "rolledback"
		} else {
			need(action != "rollforward" || prior == "rolledback", "selection_conflict")
			need(action != "promote" || prior != "rolledback", "selection_conflict")
			rows := get(tx.Rows(`SELECT verified,document FROM v3_statements WHERE release_id=$1 AND patch_id=$2`, o.release.ID, pid))
			var envs []obj
			func() {
				defer rows.Close()
				for rows.Next() {
					var ok bool
					var raw string
					stop(rows.Scan(&ok, &raw))
					need(ok, "artifact_pending")
					envs = append(envs, readObj(raw))
				}
				stop(rows.Err())
			}()
			need(len(envs) > 0, "artifact_pending")
			for _, env := range envs {
				s := o.statement(tx, a, env, false)
				need(o.active(tx, a, val(s.Payload, "target_id")), "scope_mismatch")
			}
		}
		stop(tx.Exec(`UPDATE v3_patch_status SET status=$1 WHERE patch_id=$2 AND release_id=$3`, status, pid, o.release.ID))
		if action == "rollback" {
			o.refreshGrants(tx, a)
		}
		return obj{"patch_id": dec(pid), "action": action}
	})
}
func (o *operation) approved(tx *db.AuthorityTx, a *v3.Authority, id string, n any) (obj, *v3.Signed) {
	need(o.active(tx, a, id), "artifact_unapproved")
	var doc string
	var verified bool
	var status string
	e := tx.Row(`SELECT s.document,s.verified,p.status FROM v3_statements s JOIN patches b ON b.id=s.patch_id JOIN v3_patch_status p ON p.patch_id=s.patch_id WHERE s.release_id=$1 AND s.target_id=$2 AND b.number=$3`, o.release.ID, id, num(n)).Scan(&doc, &verified, &status)
	if db.NoRow(e) {
		stop(v3.Error("artifact_unapproved"))
	}
	stop(e)
	need(verified, "artifact_pending")
	need(status == "eligible", "artifact_unapproved")
	env := readObj(doc)
	return env, o.statement(tx, a, env, false)
}
func mappingKey(id, channel, variant string) string { return id + "/" + channel + "/" + variant }
func checkTarget(s *v3.Signed, t obj, variant, license any) {
	p := s.Payload
	need(p["variant_id"] == variant && p["license_type"] == license && p["artifact"].(obj)["sha256"] == t["artifact_hash"] && p["patch_number"] == t["patch_number"] && p["artifact_key_id"] == t["artifact_key_id"] && p["encryption"] == t["encryption"], "artifact_unapproved")
}
func (o *operation) mapping() obj {
	return o.mutation(func(tx *db.AuthorityTx, a *v3.Authority) obj {
		b := o.body
		variant := chi.URLParam(o.r, "variantId")
		need(selection.Identifier(variant), "malformed")
		var id string
		for k, t := range a.Targets {
			if t["platform"] == b["platform"] && t["arch"] == b["arch"] {
				id = k
				break
			}
		}
		need(o.active(tx, a, id), "scope_mismatch")
		key := mappingKey(id, val(b, "channel"), variant)
		old := o.record(tx, "v3_mappings", key)
		revision := int64(0)
		if old != nil {
			revision = num(old["revision"])
		}
		need(dec(revision) == b["expected_mapping_revision"] && revision < math.MaxInt64, "selection_conflict")
		t := b["target"].(obj)
		var digest any
		if t["kind"] == "patch" {
			_, s := o.approved(tx, a, id, t["patch_number"])
			checkTarget(s, t, variant, b["license_type"])
			digest = s.Digest
		} else {
			need(variant == "free", "scope_mismatch")
		}
		o.storeRecord(tx, "v3_mappings", key, obj{"revision": dec(revision + 1), "target": t, "license_type": b["license_type"], "statement_sha256": digest})
		return obj{"mapping_revision": dec(revision + 1)}
	})
}
func baseTarget() obj {
	return obj{"kind": "base", "patch_number": nil, "artifact_hash": nil, "encryption": "none", "artifact_key_id": nil}
}
func issuedGrant(a *v3.Authority, id, client, channel, epoch, revision, start string) obj {
	t := a.Targets[id]
	release := a.Payload["release"].(obj)
	scope := obj{"app_id": release["app_id"], "release_version": release["release_version"], "client_id_hash": client}
	for _, k := range []string{"platform", "arch", "runtime_profile", "base_artifact_hash", "host_abi_hash"} {
		scope[k] = t[k]
	}
	d := obj{"scope": scope, "epoch": epoch, "channel": channel, "variant_id": "free", "license_type": "free", "entitlement_revision": revision, "target": baseTarget(), "not_before": start, "offline_valid_until": nil, "fallback": obj{"kind": "base", "variant_id": "free", "license_type": "free"}}
	return obj{"generation": a.Payload["generation"], "delegation_sha256": a.Digest, "target_id": id, "installation_key_id": nil, "statement_sha256": nil, "descriptor": d}
}
func revNext(v any) string {
	n := num(v)
	need(n < math.MaxInt64, "selection_conflict")
	return dec(n + 1)
}
func (o *operation) binding(tx *db.AuthorityTx, id, client string) obj {
	return o.record(tx, "v3_bindings", identity(id, client))
}
func (o *operation) assign() obj {
	return o.mutation(func(tx *db.AuthorityTx, a *v3.Authority) obj {
		b := o.body
		id, client, channel := val(b, "target_id"), val(b, "client_id_hash"), val(b, "channel")
		need(o.active(tx, a, id), "scope_mismatch")
		scope := identity(id, client)
		old := o.record(tx, "v3_assignments", scope)
		var digest any
		epoch := "0"
		if old != nil {
			epoch = val(old["descriptor"].(obj), "epoch")
			digest = v3.GrantDigest(old)
		}
		need(b["expected_epoch"] == epoch && b["expected_grant_sha256"] == digest, "selection_conflict")
		g := issuedGrant(a, id, client, channel, revNext(epoch), val(b, "entitlement_revision"), val(b, "not_before"))
		d := g["descriptor"].(obj)
		m := o.record(tx, "v3_mappings", mappingKey(id, channel, val(b, "variant_id")))
		if m == nil && b["variant_id"] != "free" {
			stop(v3.Error("artifact_unapproved"))
		}
		if m != nil && m["target"].(obj)["kind"] == "patch" {
			binding := o.binding(tx, id, client)
			need(binding != nil && binding["status"] == "active", "entitlement_denied")
			t := m["target"].(obj)
			_, s := o.approved(tx, a, id, t["patch_number"])
			checkTarget(s, t, b["variant_id"], m["license_type"])
			need(s.Digest == m["statement_sha256"], "artifact_unapproved")
			d["variant_id"] = b["variant_id"]
			d["target"] = t
			d["license_type"] = m["license_type"]
			d["offline_valid_until"] = b["offline_valid_until"]
			if cap := s.Payload["offline_expires_at"]; cap != nil {
				requireUntil := d["offline_valid_until"]
				need(requireUntil != nil && num(requireUntil) <= num(cap), "grant_expired")
			}
			g["installation_key_id"] = binding["installation_key_id"]
			g["statement_sha256"] = s.Digest
			binding["entitlement_revision"] = b["entitlement_revision"]
			o.storeRecord(tx, "v3_bindings", scope, binding)
		} else {
			need(b["variant_id"] == "free" && b["offline_valid_until"] == nil, "scope_mismatch")
			d["not_before"] = dec(time.Now().Unix())
		}
		o.storeRecord(tx, "v3_assignments", scope, g)
		return obj{"grant": g, "grant_sha256": v3.GrantDigest(g)}
	})
}
func (o *operation) refreshGrant(tx *db.AuthorityTx, a *v3.Authority, g obj) obj {
	d := g["descriptor"].(obj)
	id := val(g, "target_id")
	client := val(d["scope"].(obj), "client_id_hash")
	changed := g["delegation_sha256"] != a.Digest
	ok := true
	if g["statement_sha256"] != nil {
		err := guarded(func() {
			_, s := o.approved(tx, a, id, d["target"].(obj)["patch_number"])
			binding := o.binding(tx, id, client)
			need(s.Digest == g["statement_sha256"] && binding["status"] == "active" && binding["installation_key_id"] == g["installation_key_id"] && binding["entitlement_revision"] == d["entitlement_revision"], "entitlement_denied")
			if end := d["offline_valid_until"]; end != nil {
				need(time.Now().Unix() < num(end), "grant_expired")
			}
		})
		if err != nil {
			if _, typed := err.(v3.Error); !typed {
				stop(err)
			}
			ok = false
		}
	}
	if !changed && ok {
		return g
	}
	epoch := "1"
	if !changed {
		epoch = revNext(d["epoch"])
	}
	if !ok {
		g = issuedGrant(a, id, client, val(d, "channel"), epoch, "server-free-"+epoch, dec(time.Now().Unix()))
	} else {
		g["generation"] = a.Payload["generation"]
		g["delegation_sha256"] = a.Digest
		d["epoch"] = epoch
	}
	o.storeRecord(tx, "v3_assignments", identity(id, client), g)
	return g
}
func (o *operation) refreshGrants(tx *db.AuthorityTx, a *v3.Authority) {
	rows := get(tx.Rows(`SELECT document FROM v3_assignments WHERE release_id=$1 ORDER BY scope`, o.release.ID))
	var items []obj
	func() {
		defer rows.Close()
		for rows.Next() {
			var raw string
			stop(rows.Scan(&raw))
			items = append(items, readObj(raw))
		}
		stop(rows.Err())
	}()
	for _, g := range items {
		o.refreshGrant(tx, a, g)
	}
}
func (o *operation) putBinding() obj {
	return o.mutation(func(tx *db.AuthorityTx, a *v3.Authority) obj {
		b := o.body
		id, client := val(b, "target_id"), chi.URLParam(o.r, "clientIdHash")
		need(len(client) == 64 && allHex(client), "malformed")
		need(o.active(tx, a, id), "scope_mismatch")
		old := o.binding(tx, id, client)
		revision := "0"
		if old != nil {
			revision = val(old, "revision")
			need(old["subject_ref"] == b["subject_ref"] && old["principal"] == o.principal, "entitlement_denied")
		}
		need(b["expected_binding_revision"] == revision, "selection_conflict")
		next := revNext(revision)
		kid := get(v3.PointID(val(b, "public_key")))
		scope := identity(id, client)
		o.storeRecord(tx, "v3_bindings", scope, obj{"revision": next, "installation_key_id": kid, "public_key": b["public_key"], "subject_ref": b["subject_ref"], "principal": o.principal, "entitlement_revision": b["entitlement_revision"], "status": "pending"})
		if g := o.record(tx, "v3_assignments", scope); g != nil && g["statement_sha256"] != nil {
			o.refreshGrant(tx, a, g)
		}
		return obj{"binding_revision": next, "installation_key_id": kid}
	})
}
func allHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
