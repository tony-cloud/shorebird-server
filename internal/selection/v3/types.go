package v3

import (
	"encoding/base64"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const nativeEncryption = "transport-aes-256-gcm"
const interpreterEncryption = "artifact-aes-256-gcm"

const IOSAOTLink = "ios-aot-link"

// UsesNativeTransport selects per-grant delivery encryption and native-key proofs.
func UsesNativeTransport(o Object) bool {
	return o["runtime_profile"] == "native-aot" || o["runtime_profile"] == IOSAOTLink
}

func profile(o Object) {
	require((o["security_profile"] == "hardened-diversified") == (o["diversification_profile_id"] != nil), "scope_mismatch")
}
func target(o Object) {
	if o["runtime_profile"] == IOSAOTLink {
		require(o["platform"] == "ios" && o["arch"] == "aarch64", "scope_mismatch")
		if supplement, packaged := o["supplement"]; packaged {
			require(supplement != nil, "scope_mismatch")
		}
	}
	require((o["runtime_profile"] == "interpreter-full") == (o["host_abi_hash"] != nil), "scope_mismatch")
}
func interval(o Object, a, b string) {
	require(o[b] == nil || number(o[a]) < number(o[b]), "malformed")
}
func zero(n, h any) { require((n == "0") == (h == nil), "malformed") }
func prior(o Object) {
	zero(o["generation"], o["delegation_sha256"])
	zero(o["epoch"], o["grant_sha256"])
	require(o["generation"] != "0" || o["epoch"] == "0", "malformed")
}
func blob(o Object, limit int64) { require(number(o["size"]) <= limit, "malformed") }
func ids(entries []Object, key string) []string {
	out := make([]string, len(entries))
	for i, x := range entries {
		out[i] = x[key].(string)
	}
	return out
}
func history(o Object) map[string]string {
	m := map[string]string{}
	for _, e := range objects(o["role_history"]) {
		m[e["key_id"].(string)] = e["role"].(string)
	}
	return m
}
func revoked(o Object) map[string]bool {
	m := map[string]bool{}
	for _, id := range words(o["revoked_key_ids"]) {
		m[id] = true
	}
	return m
}
func delegation(o Object) {
	r := o["release"].(Object)
	profile(r)
	interval(o, "issued_at", "expires_at")
	var targets []string
	for _, t := range objects(o["targets"]) {
		target(t)
		require(!UsesNativeTransport(t) || r["security_profile"] == "hardened", "scope_mismatch")
		targets = append(targets, t["platform"].(string)+"/"+t["arch"].(string))
		blob(t["primary"].(Object), PackageLimit)
		if t["supplement"] != nil {
			blob(t["supplement"].(Object), PackageLimit)
		}
	}
	require(sortedUnique(targets) && sortedUnique(ids(objects(o["role_history"]), "key_id")) && sortedUnique(words(o["revoked_key_ids"])), "malformed")
	hist, rev := history(o), revoked(o)
	for k := range rev {
		require(hist[k] != "", "signer_role")
	}
	total := 0
	for role, v := range o["roles"].(Object) {
		entries := objects(v)
		total += len(entries)
		require(sortedUnique(ids(entries, "key_id")), "malformed")
		for _, k := range entries {
			interval(k, "not_before", "not_after")
			pub := unbase(k["public_key"].(string), 32, 32, base64.StdEncoding)
			id := k["key_id"].(string)
			require(strictPoint(pub) && id == "sha256:"+Hash(pub) && hist[id] == role, "signer_role")
			require(!rev[id], "signer_revoked")
		}
	}
	require(total <= 32, "malformed")
}
func encryption(o Object, native bool) {
	if native {
		require(o["encryption"] == nativeEncryption && o["artifact_key_id"] == nil, "scope_mismatch")
	} else {
		require(o["encryption"] == interpreterEncryption && o["artifact_key_id"] != nil, "scope_mismatch")
	}
}
func artifact(o Object) {
	r := o["release"].(Object)
	profile(r)
	target(o)
	native := UsesNativeTransport(o)
	encryption(o, native)
	if native {
		format := "native-aot-image-v1"
		if o["runtime_profile"] == IOSAOTLink {
			format = "ios-aot-link-vmcode-v1"
		}
		require(r["security_profile"] == "hardened" && o["format"] == format, "scope_mismatch")
	} else {
		require(o["format"] == "open-aot-vmcode-encrypted-v1", "scope_mismatch")
		blob(o["artifact"].(Object), TransportLimit)
	}
	blob(o["transport"].(Object), TransportLimit)
}
func q(o Object) {
	target(o)
	profile(o)
	prior(o["prior"].(Object))
	require(!UsesNativeTransport(o) || o["security_profile"] == "hardened", "scope_mismatch")
}
func targetSemantics(t Object, native bool) {
	if t["kind"] == "base" {
		require(t["patch_number"] == nil && t["artifact_hash"] == nil && t["encryption"] == "none" && t["artifact_key_id"] == nil, "scope_mismatch")
	} else {
		require(t["patch_number"] != nil && t["artifact_hash"] != nil, "malformed")
		encryption(t, native)
	}
}
func descriptor(o Object) {
	s := o["scope"].(Object)
	target(s)
	interval(o, "not_before", "offline_valid_until")
	t := o["target"].(Object)
	targetSemantics(t, UsesNativeTransport(s))
	require(t["kind"] != "base" || (o["variant_id"] == "free" && o["license_type"] == "free"), "scope_mismatch")
}
func grant(o Object) {
	d := o["descriptor"].(Object)
	descriptor(d)
	base := d["target"].(Object)["kind"] == "base"
	require((o["installation_key_id"] == nil) == base && (o["statement_sha256"] == nil) == base, "scope_mismatch")
}
func httpsURL(s string) *url.URL {
	u, e := url.Parse(s)
	require(e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && strings.IndexFunc(s, validURLRune) < 0, "malformed")
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		require(e == nil && n > 0 && n <= 65535, "malformed")
	}
	return u
}

var hostChars = regexp.MustCompile(`^[a-z0-9.-]+$`)

func origin(s string) {
	u := httpsURL(s)
	h := strings.ToLower(u.Hostname())
	if strings.Contains(h, ":") {
		require(net.ParseIP(h) != nil, "malformed")
		h = "[" + h + "]"
	} else {
		require(hostChars.MatchString(h), "malformed")
	}
	if p := u.Port(); p != "" && p != "443" {
		h += ":" + p
	}
	require(s == "https://"+h, "malformed")
}
func delivery(o Object) {
	httpsURL(o["download_url"].(string))
	blob(o["wire"].(Object), TransportLimit+16)
	if o["encryption"] != nil {
		e := o["encryption"].(Object)
		for _, f := range []string{"key_id", "nonce", "delivery_nonce", "aad"} {
			n := 12
			if f == "delivery_nonce" {
				n = 16
			}
			if f == "aad" {
				unbase(e[f].(string), 1536, -1, base64.RawURLEncoding)
			} else {
				unbase(e[f].(string), n, n, base64.RawURLEncoding)
			}
		}
	}
}
func challenge(o Object, issued bool) {
	zero(o["epoch"], o["grant_sha256"])
	enroll := o["action"] == "enroll"
	require((o["epoch"] == "0") == enroll, "malformed")
	require(!enroll || o["requested_key_id"] == o["installation_key_id"], "challenge_invalid")
	if o["action"] == "native-key" {
		unbase(o["requested_key_id"].(string), 12, 12, base64.RawURLEncoding)
	}
	if issued {
		origin(o["audience"].(string))
		unbase(o["nonce"].(string), 32, 32, base64.StdEncoding)
	}
}
func semantics(kind string, o Object) {
	switch kind {
	case "update-delegation":
		delegation(o)
	case "patch-artifact":
		artifact(o)
	case "release":
		profile(o)
	case "target":
		target(o)
	case "grant":
		grant(o)
	case "descriptor":
		descriptor(o)
	case "prior":
		prior(o)
	case "q":
		q(o)
	case "delivery":
		delivery(o)
	case "online-selection":
		q(o["request"].(Object))
		g := o["grant"].(Object)
		grant(g)
		require(GrantDigest(g) == o["grant_sha256"], "selection_conflict")
		require((g["statement_sha256"] == nil) == (o["delivery"] == nil), "artifact_unapproved")
		if o["delivery"] != nil {
			delivery(o["delivery"].(Object))
		}
	case "check-request":
		q(o["request"].(Object))
	case "challenge-request", "challenge":
		challenge(o, kind == "challenge")
	case "challenge-response", "redemption-request":
		challenge(o["challenge"].(Object), true)
		if kind == "redemption-request" {
			unbase(o["proof"].(string), 64, 64, base64.StdEncoding)
		}
	case "binding-request":
		point(o["public_key"].(string))
	case "authority-put":
		zero(o["expected_generation"], o["expected_delegation_sha256"])
		items := objects(o["packages"])
		require(!hasDuplicate(ids(items, "target_id")), "malformed")
		for _, p := range items {
			unbase(p["compiled_yaml"].(string), 80<<10, -1, base64.StdEncoding)
		}
	case "authority-editor-response":
		require(!hasDuplicate(ids(objects(o["targets"]), "target_id")), "malformed")
	case "assignment-request":
		zero(o["expected_epoch"], o["expected_grant_sha256"])
		interval(o, "not_before", "offline_valid_until")
	case "assignment-response":
		g := o["grant"].(Object)
		grant(g)
		require(o["generation"] == g["generation"] && o["delegation_sha256"] == g["delegation_sha256"] && o["grant_sha256"] == GrantDigest(g), "selection_conflict")
	case "mapping-request":
		t := o["target"].(Object)
		targetSemantics(t, t["artifact_key_id"] == nil)
		require(t["kind"] != "base" || o["license_type"] == "free", "scope_mismatch")
	case "activation-request", "activation-response":
		a := words(o["arches"])
		require(sortedUnique(a) && (o["status"] != "active" || len(a) > 0), "malformed")
	case "key-response":
		unbase(o["key"].(string), 32, 32, base64.StdEncoding)
	case "artifact-create-response":
		httpsURL(o["upload_url"].(string))
	}
}
