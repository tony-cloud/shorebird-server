package v3

import (
	"bytes"
	"encoding/base64"
)

func compareQ(q Object, a *Authority) string {
	require(eq(pick(q, releaseScope...), a.Payload["release"]), "scope_mismatch")
	for id, t := range a.Targets {
		if t["manifest_sha256"] == q["manifest_sha256"] && eq(pick(t, targetScope...), pick(q, targetScope...)) {
			return id
		}
	}
	panic(Error("scope_mismatch"))
}
func TargetForRequest(q Object, a *Authority) (string, error) {
	return checked(func() string { wireShape("q", q); semantics("q", q); return compareQ(q, a) })
}
func Epoch(g, prior Object) (string, error) {
	return checked(func() string {
		wireShape("prior", prior)
		semantics("prior", prior)
		older, newer := number(prior["generation"]), number(g["generation"])
		require(newer >= older, "authority_rollback")
		if newer > older {
			return "advance"
		}
		require(prior["delegation_sha256"] == g["delegation_sha256"], "authority_conflict")
		epoch := number(g["descriptor"].(Object)["epoch"])
		oldEpoch := number(prior["epoch"])
		require(epoch >= oldEpoch, "selection_conflict")
		if epoch == oldEpoch {
			require(GrantDigest(g) == prior["grant_sha256"], "selection_conflict")
			return "refresh"
		}
		return "advance"
	})
}
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func VerifySelection(doc, statement Object, a *Authority, request Object, now, nativeLimit int64, online bool) (string, error) {
	return checked(func() string {
		s := openSigned("online-selection", doc)
		p := s.Payload
		issued := number(p["issued_at"])
		times := []int64{issued}
		if online {
			require(issued >= now-300 && issued <= now+300, "trust_expired")
			a.current(now)
			times = append(times, now)
		}
		a.current(issued)
		kid := p["signer_key_id"].(string)
		key := a.roleKey("online-selection", kid, times...)
		require(signatureOK(key, s.Message(), s.Signatures[kid]), "trust_unverified")
		g := p["grant"].(Object)
		d := g["descriptor"].(Object)
		scope := pick(request, targetScope...)
		for _, k := range []string{"app_id", "release_version", "client_id_hash"} {
			scope[k] = request[k]
		}
		require(eq(request, p["request"]) && g["target_id"] == compareQ(request, a) && eq(scope, d["scope"]) && d["channel"] == request["channel"], "scope_mismatch")
		require(g["generation"] == a.Payload["generation"] && g["delegation_sha256"] == a.Digest, "authority_conflict")
		must(Epoch(g, request["prior"].(Object)))
		if g["statement_sha256"] != nil {
			require(statement != nil, "artifact_unapproved")
			st := must(VerifyStatement(statement, a, issued, nativeLimit, false, true))
			v := st.Payload
			if online {
				require(number(v["issued_at"]) <= now, "trust_expired")
				a.roleKey("patch-artifact", v["signer_key_id"].(string), now)
			}
			t := d["target"].(Object)
			require(st.Digest == g["statement_sha256"] && v["target_id"] == g["target_id"] && t["artifact_hash"] == v["artifact"].(Object)["sha256"] && eq(pick(t, "patch_number", "encryption", "artifact_key_id"), pick(v, "patch_number", "encryption", "artifact_key_id")) && eq(pick(d, "license_type", "variant_id"), pick(v, "license_type", "variant_id")), "artifact_unapproved")
			until, cap := d["offline_valid_until"], v["offline_expires_at"]
			require(cap == nil || (until != nil && number(until) <= number(cap)), "grant_expired")
			delivery := p["delivery"].(Object)
			if v["runtime_profile"] == "native-aot" {
				enc, ok := delivery["encryption"].(Object)
				require(ok && number(delivery["wire"].(Object)["size"]) == 16+number(v["transport"].(Object)["size"]), "artifact_unapproved")
				require(bytes.Equal(unbase(enc["aad"].(string), 1536, -1, base64.RawURLEncoding), DeliveryAAD(g, v, enc["delivery_nonce"].(string))), "artifact_unapproved")
			} else {
				require(delivery["encryption"] == nil && eq(delivery["wire"], v["transport"]), "artifact_unapproved")
			}
		} else {
			require(statement == nil, "artifact_unapproved")
		}
		if end := d["offline_valid_until"]; end != nil && now >= number(end) {
			return "grant_expired"
		}
		if now < number(d["not_before"]) {
			return "future"
		}
		return d["target"].(Object)["kind"].(string)
	})
}
func CheckCAS(request, current Object, revision string) error {
	if request["expected_generation"] != current["generation"] || request["expected_delegation_sha256"] != current["delegation_sha256"] {
		return Error("authority_conflict")
	}
	if ep, ok := request["expected_epoch"]; ok && (ep != current["epoch"] || request["expected_grant_sha256"] != current["grant_sha256"]) {
		return Error("selection_conflict")
	}
	if revision != "" && request["expected_"+revision] != current[revision] {
		return Error("selection_conflict")
	}
	return nil
}
func Registration(a *Authority, r Object, prev *Authority, verified map[string]bool, draft map[string]bool, assoc map[string]Object) (string, error) {
	return checked(func() string {
		items := objects(r["packages"])
		if prev != nil && prev.Digest == a.Digest {
			for _, item := range items {
				id := item["target_id"].(string)
				require(verified[id] && eq(assoc[id], pick(item, "release_artifact_id", "supplement_artifact_id")), "authority_conflict")
			}
			return "retry"
		}
		var generation int64
		var digest any
		if prev != nil {
			generation = number(prev.Payload["generation"])
			digest = prev.Digest
		}
		require(r["expected_generation"] == decimal(generation) && r["expected_delegation_sha256"] == digest && number(a.Payload["generation"])-generation == 1, "authority_conflict")
		added := map[string]bool{}
		for id, t := range a.Targets {
			if prev != nil && prev.Targets[id] != nil {
				continue
			}
			require(draft[t["platform"].(string)], "scope_mismatch")
			added[id] = true
		}
		require(len(added) == len(items) && len(verified) == len(added), "scope_mismatch")
		for _, item := range items {
			id := item["target_id"].(string)
			require(added[id] && verified[id] && (a.Targets[id]["supplement"] == nil) == (item["supplement_artifact_id"] == nil), "scope_mismatch")
		}
		if len(added) > 0 {
			return "append"
		}
		return "renew"
	})
}
