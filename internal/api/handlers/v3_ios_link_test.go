package handlers

import (
	"encoding/base64"
	"os"
	"testing"

	v3 "github.com/shorebird-server/internal/selection/v3"
)

func iosLinkContent(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../../testdata/selection-v3/content/ios-aot-link-" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (f *serviceFixture) rejectInvalidIOSPackages(t *testing.T, primary, supplement []byte) {
	t.Helper()
	reject := func(target, pkg obj) {
		t.Helper()
		delegation := clone(f.delegation)
		delegation["targets"] = []any{target}
		pkg["target_id"] = v3.TargetID(f.release, target)
		body := clone(f.packageBody)
		body["delegation"] = f.root.env("update-delegation", delegation)
		body["packages"] = []any{pkg}
		if r := f.call(t, "PUT", f.path+"/update-authority", f.owner, body, 409); r["code"] != "scope_mismatch" {
			t.Fatalf("unexpected admission failure %v", r)
		}
	}
	original := elems(f.packageBody["packages"])[0]
	for k, v := range (obj{"arch": "x86_64", "platform": "macos", "host_abi_hash": v3.Hash(primary), "supplement": nil}) {
		target, pkg := clone(f.target), clone(original)
		target[k] = v
		if k == "supplement" {
			pkg["supplement_artifact_id"] = nil
		}
		reject(target, pkg)
	}
	// The signed hashes and IDs match, but the object has the wrong release role.
	target, pkg := clone(f.target), clone(original)
	target["primary"] = target["supplement"]
	pkg["release_artifact_id"] = pkg["supplement_artifact_id"]
	reject(target, pkg)
	target, pkg = clone(f.target), clone(original)
	target["supplement"] = target["primary"]
	pkg["supplement_artifact_id"] = pkg["release_artifact_id"]
	reject(target, pkg)

	const mode = "aot_patch_runtime_mode: ios-aot-link\n"
	for _, config := range []string{
		"", "aot_patch_runtime_mode: native-aot\n", "aot_patch_runtime_mode: dart-bytecode-interpreter\n",
		mode + "aot_patch_base_snapshot_hash: " + val(f.target, "base_artifact_hash") + "\n",
		mode + "aot_patch_host_abi: null\n", mode + "aot_patch_full_replacement: true\n",
		mode + "aot_patch_structural_updates: true\n",
	} {
		target, yaml := f.compiledPackageWithMode(t, f.release, primary, supplement, config)
		pkg := clone(original)
		pkg["compiled_yaml"] = base64.StdEncoding.EncodeToString(yaml)
		reject(target, pkg)
	}
}

func (f *serviceFixture) rejectInvalidIOSStatements(t *testing.T, path string, statement obj) {
	t.Helper()
	diversified := clone(f.release)
	diversified["security_profile"] = "hardened-diversified"
	diversified["diversification_profile_id"] = "sha256:" + v3.Hash([]byte("profile"))
	for _, change := range []obj{
		{"release": diversified},
		{"format": "native-aot-image-v1"},
		{"format": "open-aot-vmcode-encrypted-v1"},
		{"runtime_profile": "native-aot", "format": "native-aot-image-v1"},
		{"encryption": "artifact-aes-256-gcm", "artifact_key_id": "interpreter-key"},
		{"artifact_key_id": "unexpected-key"},
		{"base_artifact_hash": v3.Hash([]byte("different release"))},
	} {
		s := clone(statement)
		for key, value := range change {
			s[key] = value
		}
		body := f.mut(obj{"statement": f.artifact.env("patch-artifact", s)})
		if r := f.call(t, "POST", path, f.owner, body, 409); r["code"] != "scope_mismatch" {
			t.Fatalf("unexpected statement failure for %v: %v", change, r)
		}
	}
	for blob, limit := range map[string]int{"artifact": 1048576, "transport": v3.TransportLimit} {
		s := clone(statement)
		s[blob].(obj)["size"] = dec(int64(limit + 1))
		body := f.mut(obj{"statement": f.artifact.env("patch-artifact", s)})
		f.call(t, "POST", path, f.owner, body, 400)
	}
}
