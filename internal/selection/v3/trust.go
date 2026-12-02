package v3

import (
	"bytes"
	"encoding/base64"
	"time"
)

type Trust struct {
	Root, Build             Object
	RootDigest, BuildDigest string
	Lineage                 []string
	Roles                   map[string]string
}

var devIDs = map[string]bool{
	"sha256:bef60c6fb8ed0cee372bf3f5dee7a81e6ef562f6bddabdbb0612a04d087d5be5": true,
	"sha256:7302c152e1883da63648525844fff567c61a4f0542f6b7948ca2e10d4f2a986d": true,
	"sha256:157f2b10ae226c8018d84b362337ebac589b3d8c3e5ebf56e301a895760b08e8": true,
	"sha256:aea5e3ecea9aa2528a221cde9b78b93fe5cc1bac58ae2ca5c7b2323c4038718a": true,
	"sha256:f966fc50ffde3e77aac041c4ecd7d049b9b3b0ef56740f365bb029b3a8a436bd": true,
	"sha256:4ecffcf1d02a6468e1f016e9c2507ca54d29830e803d1bf3052b6e22d47077a3": true,
	"sha256:34750f98bd59fcfc946da45aaabe933be154a4b5094e1c4abf42866505f3c97e": true,
}

func date(x any) int64 {
	s := x.(string)
	t, e := time.Parse("2006-01-02T15:04:05Z", s)
	require(e == nil && t.Year() > 0 && t.Format("2006-01-02T15:04:05Z") == s, "trust_malformed")
	return t.Unix()
}
func (t *Trust) current(now int64) {
	require(now < date(t.Root["expires_at"]) && date(t.Build["issued_at"]) <= now && now < date(t.Build["expires_at"]), "trust_expired")
}
func legacy(kind string, raw []byte) Object {
	v := parse(raw, TrustLimit, true)
	s := docs[kind+".v2.schema.json"]
	require(shapeOK(s, s, v), "trust_malformed")
	return v.(Object)
}
func pub(k Object) []byte {
	p := unbase(k["public_key"].(string), 32, 32, base64.StdEncoding)
	require("sha256:"+Hash(p) == k["key_id"], "trust_malformed")
	require(strictPoint(p), "trust_unverified")
	return p
}
func rootKeys(r Object) map[string][]byte {
	m := map[string][]byte{}
	for _, k := range objects(r["keys"]) {
		id := k["key_id"].(string)
		require(m[id] == nil, "trust_malformed")
		m[id] = pub(k)
	}
	require(len(m) <= 32 && number(r["threshold"]) <= int64(len(m)), "trust_malformed")
	date(r["expires_at"])
	return m
}
func threshold(r Object, kind string, raw []byte, sigs map[string][]byte, all bool) {
	m := rootKeys(r)
	msg := []byte("open-shorebird." + kind + "-signature.v2:" + Hash(raw))
	if kind == "update-delegation" {
		msg = []byte("open-shorebird.update-delegation-signature.v3:" + Hash(raw))
	}
	n := 0
	for k, s := range sigs {
		if p := m[k]; p != nil && signatureOK(p, msg, s) {
			n++
		} else {
			require(!all, "trust_unverified")
		}
	}
	require(int64(n) >= number(r["threshold"]), "trust_unverified")
}
func verifyTrust(bundle Object, pin []byte, floor int64, production bool) *Trust {
	wireShape("release-trust", bundle)
	require(len(Canonical(bundle)) <= TrustLimit, "malformed")
	root := legacy("release-root", pin)
	rootRaw := pin
	roles := map[string]string{}
	lineage := []string{Hash(pin)}
	record := func(r Object) {
		for k := range rootKeys(r) {
			roles[k] = "root"
		}
	}
	record(root)
	for i, item := range objects(bundle["root_chain"]) {
		raw := unbase(item["payload"].(string), TrustLimit, -1, base64.StdEncoding)
		n := legacy("release-root", raw)
		sigs := readSigs(item)
		if i == 0 && bytes.Equal(raw, pin) {
			threshold(root, "release-root", raw, sigs, false)
			continue
		}
		require(number(n["version"]) > number(root["version"]) && number(n["version"])-number(root["version"]) == 1, "trust_unverified")
		threshold(root, "release-root", raw, sigs, false)
		threshold(n, "release-root", raw, sigs, false)
		record(n)
		root = n
		rootRaw = raw
		lineage = append(lineage, Hash(raw))
	}
	env := bundle["delegations"].(Object)
	raw := unbase(env["payload"].(string), TrustLimit, -1, base64.StdEncoding)
	build := legacy("release-delegations", raw)
	require(build["root_version"] == root["version"], "trust_unverified")
	threshold(root, "release-delegations", raw, readSigs(env), false)
	require(number(build["version"]) >= floor, "trust_rollback")
	require(date(build["issued_at"]) < date(build["expires_at"]), "trust_malformed")
	revoked := revoked(build)
	count := 0
	for role, entries := range build["roles"].(Object) {
		for _, entry := range objects(entries) {
			count++
			pub(entry)
			id := entry["key_id"].(string)
			require(roles[id] == "" && !revoked[id] && date(entry["not_before"]) < date(entry["not_after"]), "trust_malformed")
			roles[id] = role
		}
	}
	require(count <= 32, "trust_malformed")
	for k, role := range roles {
		require(!production || role != "root" || !devIDs[k], "trust_development")
	}
	return &Trust{root, build, Hash(rootRaw), Hash(raw), lineage, roles}
}
func prefix(older, newer *Trust) {
	require(len(newer.Lineage) >= len(older.Lineage), "authority_rollback")
	for i, h := range older.Lineage {
		require(h == newer.Lineage[i], "authority_conflict")
	}
	a, b := number(older.Build["version"]), number(newer.Build["version"])
	require(a <= b, "authority_rollback")
	require(a < b || older.BuildDigest == newer.BuildDigest, "authority_conflict")
}

type Authority struct {
	*Signed
	Trust   *Trust
	Targets map[string]Object
	History map[string]string
	Revoked map[string]bool
}

func (a *Authority) current(now int64) {
	a.Trust.current(now)
	require(number(a.Payload["issued_at"]) <= now && now < number(a.Payload["expires_at"]), "trust_expired")
}

type VerifyOptions struct {
	Pin         []byte
	Floor, Now  int64
	Previous    *Authority
	Observed    []*Trust
	Live        bool
	development bool
}

func VerifyAuthority(doc, bundle Object, opt VerifyOptions) (*Authority, error) {
	return checked(func() *Authority {
		s := openSigned("update-delegation", doc)
		o := s.Payload
		t := verifyTrust(bundle, opt.Pin, opt.Floor, !opt.development)
		require(o["root_version"] == decimal(number(t.Root["version"])) && o["root_sha256"] == t.RootDigest && o["build_delegations_version"] == decimal(number(t.Build["version"])) && o["build_delegations_sha256"] == t.BuildDigest, "trust_unverified")
		threshold(t.Root, "update-delegation", s.Raw, s.Signatures, true)
		at := number(o["issued_at"])
		require(at <= opt.Now, "trust_expired")
		t.current(at)
		a := &Authority{s, t, map[string]Object{}, history(o), revoked(o)}
		if opt.Live {
			a.current(opt.Now)
		}
		for _, target := range objects(o["targets"]) {
			a.Targets[TargetID(o["release"].(Object), target)] = target
		}
		for _, seen := range append([]*Trust{t}, opt.Observed...) {
			prefix(seen, t)
			for k := range revoked(seen.Build) {
				require(a.Revoked[k], "signer_revoked")
			}
			for k, r := range seen.Roles {
				require(a.History[k] == r, "signer_role")
			}
		}
		for k, r := range t.Roles {
			require(r == "root" || !a.Revoked[k], "signer_revoked")
		}
		if prev := opt.Previous; prev != nil {
			require(eq(prev.Payload["release"], o["release"]), "scope_mismatch")
			old, n := number(prev.Payload["generation"]), number(o["generation"])
			require(n >= old, "authority_rollback")
			require(old != n || prev.Digest == a.Digest, "authority_conflict")
			prefix(prev.Trust, t)
			for id, target := range prev.Targets {
				require(eq(a.Targets[id], target), "scope_mismatch")
			}
			for id, r := range prev.History {
				require(a.History[id] == r, "signer_role")
			}
			for id := range prev.Revoked {
				require(a.Revoked[id], "signer_revoked")
			}
		}
		return a
	})
}
func (a *Authority) roleKey(role, id string, times ...int64) []byte {
	require(!a.Revoked[id], "signer_revoked")
	for _, k := range objects(a.Payload["roles"].(Object)[role]) {
		if k["key_id"] != id {
			continue
		}
		for _, t := range times {
			require(number(k["not_before"]) <= t && t < number(k["not_after"]), "signer_outside_window")
		}
		return unbase(k["public_key"].(string), 32, 32, base64.StdEncoding)
	}
	panic(Error("signer_role"))
}

var targetScope = []string{"platform", "arch", "runtime_profile", "base_artifact_hash", "host_abi_hash"}
var releaseScope = []string{"app_id", "release_version", "toolchain_id", "security_profile", "diversification_profile_id"}

func VerifyStatement(doc Object, a *Authority, now, nativeLimit int64, register, live bool) (*Signed, error) {
	return checked(func() *Signed {
		s := openSigned("patch-artifact", doc)
		p := s.Payload
		t := a.Targets[p["target_id"].(string)]
		require(t != nil && eq(p["release"], a.Payload["release"]) && eq(pick(p, targetScope...), pick(t, targetScope...)), "scope_mismatch")
		if p["runtime_profile"] == "native-aot" {
			blob(p["artifact"].(Object), nativeLimit)
		}
		issued := number(p["issued_at"])
		require(issued <= now, "trust_expired")
		if register {
			a.current(issued)
		}
		times := []int64{issued}
		if live {
			a.current(now)
			times = append(times, now)
		}
		id := p["signer_key_id"].(string)
		key := a.roleKey("patch-artifact", id, times...)
		require(signatureOK(key, s.Message(), s.Signatures[id]), "artifact_unapproved")
		return s
	})
}

func (a *Authority) CheckOnlineKey(id string, now int64) error {
	_, e := checked(func() bool { a.current(now); a.roleKey("online-selection", id, now); return true })
	return e
}
