package v3

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/shorebird-server/internal/firstpartytls"
	"gopkg.in/yaml.v3"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type PackageProof struct {
	Trust       *Trust
	Manifest    Object
	NativeLimit int64
	Arches      []string
}

var envelopeUTC = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)

var token = regexp.MustCompile(`(?m)^shorebird_build_manifest: (v[23])\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\n?\z`)

func yamlObject(raw []byte, now int64) Object {
	require(utf8.Valid(raw), "malformed")
	var doc yaml.Node
	d := yaml.NewDecoder(bytes.NewReader(raw))
	require(d.Decode(&doc) == nil && len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode, "malformed")
	var extra yaml.Node
	require(d.Decode(&extra) == io.EOF, "malformed")
	var ca string
	var hasCA bool
	var spkiPins string
	var hasSpkiPins bool
	var visit func(*yaml.Node, int)
	visit = func(n *yaml.Node, depth int) {
		require(depth <= 16 && n.Kind != yaml.AliasNode, "malformed")
		if n.Kind == yaml.MappingNode {
			seen := map[string]bool{}
			for i := 0; i < len(n.Content); i += 2 {
				k := n.Content[i]
				require(k.Kind == yaml.ScalarNode && k.ShortTag() == "!!str" && !seen[k.Value], "malformed")
				seen[k.Value] = true
				if k.Value == "update_service_ca_der" {
					v := n.Content[i+1]
					require(depth == 0 && k.Style == 0 && k.Anchor == "" && v.Kind == yaml.ScalarNode && v.ShortTag() == "!!str" && v.Style == 0 && v.Anchor == "", "malformed")
					hasCA = true
					ca = v.Value
					lines := bytes.Split(raw, []byte{'\n'})
					require(k.Line >= 1 && k.Line <= len(lines) && string(lines[k.Line-1]) == "update_service_ca_der: "+ca, "malformed")
				}
				if k.Value == "update_service_spki_pins" {
					v := n.Content[i+1]
					require(depth == 0 && k.Style == 0 && k.Anchor == "" && v.Kind == yaml.ScalarNode && v.ShortTag() == "!!str" && v.Style == 0 && v.Anchor == "", "malformed")
					hasSpkiPins = true
					spkiPins = v.Value
					lines := bytes.Split(raw, []byte{'\n'})
					require(k.Line >= 1 && k.Line <= len(lines) && string(lines[k.Line-1]) == "update_service_spki_pins: "+spkiPins, "malformed")
				}
				visit(n.Content[i+1], depth+1)
			}
		} else {
			for _, child := range n.Content {
				visit(child, depth+1)
			}
		}
	}
	visit(doc.Content[0], 0)
	var out Object
	require(doc.Decode(&out) == nil, "malformed")
	if hasCA {
		_, err := firstpartytls.Root(ca, time.Unix(now, 0))
		require(err == nil, "malformed")
		require((out["security_profile"] == "hardened" || out["security_profile"] == "hardened-diversified") && eq(out["selection_protocol"], 3) && out["security_development_exceptions"] == false, "scope_mismatch")
		base, ok := out["base_url"].(string)
		require(ok, "malformed")
		_, _, err = firstpartytls.Base(base)
		require(err == nil, "malformed")
	}
	if hasSpkiPins {
		_, err := firstpartytls.ValidateSpkiPins(spkiPins)
		require(err == nil, "malformed")
		require((out["security_profile"] == "hardened" || out["security_profile"] == "hardened-diversified") && eq(out["selection_protocol"], 3) && out["security_development_exceptions"] == false, "scope_mismatch")
		base, ok := out["base_url"].(string)
		require(ok, "malformed")
		_, _, err = firstpartytls.Base(base)
		require(err == nil, "malformed")
	}
	_, nested := out["shorebird_build_manifest"]
	require(!nested, "malformed")
	return out
}
func VerifyPackage(raw []byte, release, t Object, opt VerifyOptions) (*PackageProof, error) {
	return checked(func() *PackageProof {
		wireShape("release", release)
		profile(release)
		wireShape("target", t)
		target(t)
		require(len(raw) <= 80<<10, "malformed")
		ix := token.FindSubmatchIndex(raw)
		require(ix != nil, "malformed")
		part := func(n int) string { return string(raw[ix[n*2]:ix[n*2+1]]) }
		version := 2
		if release["security_profile"] == "hardened-diversified" {
			version = 3
		}
		require(part(1) == fmt.Sprintf("v%d", version), "scope_mismatch")
		man := unbase(part(2), 16<<10, -1, base64.RawURLEncoding)
		sig := unbase(part(3), 64, 64, base64.RawURLEncoding)
		bundle := parse(unbase(part(4), TrustLimit, -1, base64.RawURLEncoding), TrustLimit, false)
		wireShape("release-trust", bundle)
		trust := verifyTrust(bundle.(Object), opt.Pin, opt.Floor, !opt.development)
		trust.current(opt.Now)
		m := parse(man, 16<<10, true)
		s := docs[fmt.Sprintf("build-manifest.v%d.schema.json", version)]
		require(shapeOK(s, s, m), "malformed")
		manifest := m.(Object)
		cfg := raw[:ix[0]]
		require(manifest["security_profile"] == release["security_profile"] && manifest["toolchain_id"] == release["toolchain_id"] && manifest["diversification_profile_id"] == release["diversification_profile_id"] && manifest["delegations_sha256"] == trust.BuildDigest && manifest["config_sha256"] == Hash(cfg) && Hash(man) == t["manifest_sha256"] && (opt.development || manifest["development_exceptions"] == false), "scope_mismatch")
		if manifest["diversification_profile_id"] == "sha256:832856d0bed27833434e3f26b65d03cedc313f9850c2577ca7565c4dc644f46d" {
			require(manifest["development_exceptions"] == true, "malformed")
		}
		id := manifest["signer_key_id"].(string)
		require(!revoked(trust.Build)[id], "signer_revoked")
		require(trust.Roles[id] != "", "signer_untrusted")
		require(trust.Roles[id] == "build-manifest", "signer_role")
		for _, k := range objects(trust.Build["roles"].(Object)["build-manifest"]) {
			if k["key_id"] != id {
				continue
			}
			require(date(k["not_before"]) <= opt.Now && opt.Now < date(k["not_after"]), "signer_outside_window")
			require(signatureOK(pub(k), []byte("open-shorebird.build-manifest-signature.v2:"+Hash(man)), sig), "trust_unverified")
		}
		y := yamlObject(cfg, opt.Now)
		expected := Object{"app_id": release["app_id"], "aot_patch_app_build_id": release["release_version"], "security_profile": release["security_profile"], "toolchain_id": release["toolchain_id"], "security_contract_version": version, "selection_protocol": 3, "patch_verification": "strict", "patch_response_verification": "required"}
		for k, v := range expected {
			require(eq(y[k], v), "scope_mismatch")
		}
		get := func(k string, alt any) any {
			v, ok := y[k]
			if ok {
				return v
			}
			return alt
		}
		_, hasProfile := y["diversification_profile_id"]
		_, secret := y["aot_patch_key_hex"]
		require(eq(get("security_development_exceptions", false), manifest["development_exceptions"]) && eq(y["diversification_profile_id"], release["diversification_profile_id"]) && (version == 3 || !hasProfile) && !secret, "scope_mismatch")
		for _, k := range []string{"app_id", "base_url", "patch_verification", "patch_response_verification", "auto_update"} {
			v, ok := y[k]
			if !ok {
				continue
			}
			val, str := v.(string)
			if k == "auto_update" {
				b, ok := v.(bool)
				require(ok, "scope_mismatch")
				val = strconv.FormatBool(b)
			} else {
				require(str, "scope_mismatch")
			}
			require(regexp.MustCompile(`(?m)^[ \t]*`+k+`[ \t]*:[ \t]*`+regexp.QuoteMeta(val)+`[ \t]*\r?$`).Match(cfg), "scope_mismatch")
		}
		u, ok := y["base_url"].(string)
		require(ok, "scope_mismatch")
		httpsURL(u)
		if v, ok := y["patch_public_key"]; ok {
			p, ok := v.(string)
			require(ok && len(unbase(p, 16<<10, -1, base64.StdEncoding)) > 0, "malformed")
		}
		platform := t["platform"].(string)
		arches := []string{}
		present := false
		for _, m := range objects(manifest["modules"]) {
			arch := m["arch"].(string)
			require(m["platform"] == platform && (arch == "aarch64" || platform == "android" || (platform != "ios" && arch == "x86_64")), "scope_mismatch")
			arches = append(arches, arch)
			present = present || arch == t["arch"]
		}
		require(!hasDuplicate(arches), "malformed")
		require(present, "scope_mismatch")
		decl, ok := y["deployment_trust"].(string)
		require(ok && regexp.MustCompile(`(?m)^deployment_trust: `+regexp.QuoteMeta(decl)+`\r?$`).Match(cfg), "scope_mismatch")
		want := map[string]string{"ios": "ios-signed-distribution", "android": "android-installed-signers", "macos": "macos-team", "linux": "linux-protected-deployment", "windows": "windows-authenticode-engine"}[platform]
		identity := manifest["package_identity"].(Object)
		dev := decl == "development-fixture" && manifest["development_exceptions"] == true
		require(decl == want || dev, "scope_mismatch")
		for k, p := range map[string]string{"android_signing_cert_sha256": "android", "apple_team_ids": "macos", "windows_signing_cert_sha256": "windows"} {
			var pins []string
			if a, ok := identity[k]; ok {
				pins = words(a)
			}
			require(!hasDuplicate(pins), "malformed")
			require((len(pins) > 0) == (!dev && platform == p), "scope_mismatch")
		}
		runtime := t["runtime_profile"]
		if runtime == IOSAOTLink {
			_, base := y["aot_patch_base_snapshot_hash"]
			_, abi := y["aot_patch_host_abi"]
			require(release["security_profile"] == "hardened" && y["aot_patch_runtime_mode"] == IOSAOTLink && !base && !abi, "scope_mismatch")
		} else if runtime == "native-aot" {
			require(get("aot_patch_runtime_mode", "native-aot") == "native-aot" && y["aot_patch_base_snapshot_hash"] == nil && y["aot_patch_host_abi"] == nil, "scope_mismatch")
		} else {
			require(y["aot_patch_runtime_mode"] == "dart-bytecode-interpreter" && eq(y["aot_patch_base_snapshot_hash"], t["base_artifact_hash"]) && eq(y["aot_patch_host_abi"], t["host_abi_hash"]), "scope_mismatch")
		}
		require(get("aot_patch_full_replacement", false) == (runtime == "interpreter-full") && get("aot_patch_structural_updates", false) == (runtime == "interpreter-structural"), "scope_mismatch")
		limit := int64(NativeDefault)
		if x, found := y["native_patch_max_bytes"]; found {
			n, ok := x.(int)
			require(ok && n > 0 && regexp.MustCompile(`(?m)^native_patch_max_bytes:[ \t]*`+strconv.Itoa(n)+`[ \t]*\r?$`).Match(cfg), "malformed")
			limit = int64(n)
		}
		return &PackageProof{trust, manifest, limit, arches}
	})
}

// envelopeFields mirrors the VM's closed encrypted-v1 objects. Optional
// metadata must be omitted when absent because the VM accepts only strings.
func envelopeFields(o Object, required, optional string) {
	allowed := map[string]bool{}
	for _, key := range strings.Fields(required) {
		_, ok := o[key]
		require(ok, "artifact_unapproved")
		allowed[key] = true
	}
	for _, key := range strings.Fields(optional) {
		allowed[key] = true
	}
	for key := range o {
		require(allowed[key], "artifact_unapproved")
	}
}

func envelopeBase64(o Object, key string, length int) int {
	text, ok := o[key].(string)
	require(ok && len(text) > 0, "artifact_unapproved")
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	require(err == nil && base64.StdEncoding.EncodeToString(raw) == text && (length < 0 || len(raw) == length), "artifact_unapproved")
	return len(raw)
}

func CheckInterpreter(raw []byte, p Object) error {
	_, e := checked(func() bool {
		b := p["artifact"].(Object)
		require(number(b["size"]) == int64(len(raw)) && b["sha256"] == Hash(raw), "artifact_unapproved")
		v, ok := parse(raw, TransportLimit, false).(Object)
		require(ok && v["format"] == "open-aot-vmcode-encrypted-v1", "artifact_unapproved")
		m, ok := v["metadata"].(Object)
		require(ok, "artifact_unapproved")
		en, ok := v["encryption"].(Object)
		require(ok && en["algorithm"] == "AES-256-GCM" && eq(en["key_id"], p["artifact_key_id"]), "artifact_unapproved")
		envelopeFields(v, "format metadata payload_kind encryption payload_sha256 encrypted_payload_base64", "reconstructed_size")
		envelopeFields(en, "algorithm key_id nonce_base64 tag_base64 aad_sha256", "")
		envelopeFields(m, "app_id app_build_id base_snapshot_hash patch_snapshot_hash sdk_hash flavor_id license_type runtime_mode target_arch target_os", "base_flavor_id base_license_type obfuscation_map_hash bytecode_profile_id offline_expires_at")
		for _, value := range m {
			_, ok := value.(string)
			require(ok, "artifact_unapproved")
		}
		require(v["payload_kind"] == "full-snapshot" && en["aad_sha256"] == Hash(Canonical(m)), "artifact_unapproved")
		payloadHash, ok := v["payload_sha256"].(string)
		require(ok && len(payloadHash) == 64 && m["patch_snapshot_hash"] == payloadHash, "artifact_unapproved")
		_, err := hex.DecodeString(payloadHash)
		require(err == nil, "artifact_unapproved")
		envelopeBase64(en, "nonce_base64", 12)
		envelopeBase64(en, "tag_base64", 16)
		size := envelopeBase64(v, "encrypted_payload_base64", -1)
		if declared, exists := v["reconstructed_size"]; exists {
			n, ok := declared.(json.Number)
			require(ok && string(n) == strconv.Itoa(size), "artifact_unapproved")
		}
		r := p["release"].(Object)
		a := p["arch"]
		if a == "x86_64" {
			a = "x64"
		} else if a == "aarch64" {
			a = "arm64"
		}
		for k, v := range (Object{"app_id": r["app_id"], "app_build_id": r["release_version"], "base_snapshot_hash": p["base_artifact_hash"], "target_os": p["platform"], "target_arch": a, "runtime_mode": "dart-bytecode-interpreter", "flavor_id": p["variant_id"], "license_type": p["license_type"], "bytecode_profile_id": r["diversification_profile_id"]}) {
			require(eq(m[k], v), "artifact_unapproved")
		}
		var cap any
		if exp := m["offline_expires_at"]; exp != nil {
			s, ok := exp.(string)
			require(ok && envelopeUTC.MatchString(s), "artifact_unapproved")
			t, e := time.Parse(time.RFC3339Nano, s)
			require(e == nil && t.Unix() >= 0 && t.Unix() <= 253402300799, "artifact_unapproved")
			cap = decimal(t.Unix())
		}
		require(eq(cap, p["offline_expires_at"]), "artifact_unapproved")
		return true
	})
	return e
}
