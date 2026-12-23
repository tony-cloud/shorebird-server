package handlers

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/shorebird-server/internal/db"
	v3 "github.com/shorebird-server/internal/selection/v3"
	"github.com/shorebird-server/internal/storage"
)

// TestV3HardenedDiversifiedAndSpkiPins exercises a complete P4+P5 HTTP server
// lifecycle for a hardened-diversified interpreter release carrying operator
// SPKI pins (current + backup): admission validation, negative rejections
// (single/duplicate SPKI pins, DEVELOPMENT-ONLY diversification profile in
// production, mismatched/missing bytecode_profile_id on patch finalize,
// mismatched diversification_profile_id/security_profile on device check),
// and positive signed grant + interpreter key delivery.
func TestV3HardenedDiversifiedAndSpkiPins(t *testing.T) {
	runV3HardenedDiversifiedAndSpkiPins(t, newAPIFixture(t))
}

func TestV3HardenedDiversifiedAndSpkiPinsPostgres(t *testing.T) {
	dsn := os.Getenv("SHOREBIRD_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("SHOREBIRD_REQUIRE_POSTGRES") == "1" {
			t.Fatal("mandatory PostgreSQL database unavailable")
		}
		t.Skip("set SHOREBIRD_TEST_POSTGRES_DSN to a disposable database")
	}
	ctx := context.Background()
	conn := get(pgx.Connect(ctx, dsn))
	defer conn.Close(ctx)
	schema := "p5_div_spki_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, e := conn.Exec(ctx, "CREATE SCHEMA "+schema); e != nil {
		t.Fatal(e)
	}
	defer conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	u := get(url.Parse(dsn))
	query := u.Query()
	query.Set("search_path", schema)
	u.RawQuery = query.Encode()
	store := get(db.NewPostgresStore(ctx, u.String()))
	defer store.Close()
	if _, e := store.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	runV3HardenedDiversifiedAndSpkiPins(t, newAPIFixtureForStore(t, store, ""))
}

func runV3HardenedDiversifiedAndSpkiPins(t *testing.T, api *apiFixture) {
	t.Helper()
	f := &serviceFixture{
		apiFixture: api,
		root:       newSigner(t),
		online:     newSigner(t),
		artifact:   newSigner(t),
		build:      newSigner(t),
		client:     v3.Hash([]byte("diversified-spki-install")),
		native:     false,
	}

	const devProfileID = "sha256:832856d0bed27833434e3f26b65d03cedc313f9850c2577ca7565c4dc644f46d"
	prodProfileID := "sha256:" + v3.Hash([]byte("operator-lineage-diversification-profile-v3"))
	otherProfileID := "sha256:" + v3.Hash([]byte("foreign-lineage-diversification-profile-v3"))
	pinCurrent := "sha256/" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	pinBackup := "sha256/" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))

	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer div-provider" || r.TLS == nil {
			w.WriteHeader(403)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		req := readObj(string(raw))
		if req["target_id"] != f.tid || req["requested_key_id"] != "div-interpreter-key" {
			w.WriteHeader(403)
			return
		}
		w.Write(bytes.Repeat([]byte{0x5a}, 32))
	}))
	t.Cleanup(provider.Close)

	server := httptest.NewUnstartedServer(nil)
	f.base = "https://" + server.Listener.Addr().String()
	objects, err := storage.NewLocalStore(t.TempDir(), f.base, "div-test-storage")
	if err != nil {
		t.Fatal(err)
	}
	f.objects = objects

	now := time.Now().UTC()
	start := now.Add(-time.Hour).Format("2006-01-02T15:04:05Z")
	end := now.Add(time.Hour).Format("2006-01-02T15:04:05Z")
	pin := obj{
		"schema":           "open-shorebird.release-root",
		"contract_version": 2,
		"version":          1,
		"threshold":        1,
		"keys":             []any{f.root.entry()},
		"expires_at":       end,
	}
	bk := f.build.entry()
	bk["not_before"] = start
	bk["not_after"] = end
	delegates := obj{
		"schema":           "open-shorebird.release-delegations",
		"contract_version": 2,
		"version":          1,
		"root_version":     1,
		"issued_at":        start,
		"expires_at":       end,
		"roles":            obj{"build-manifest": []any{bk}, "artifact-catalog": []any{}},
		"revoked_key_ids":  []any{},
	}
	f.trust = obj{
		"schema":           "open-shorebird.release-trust",
		"contract_version": 2,
		"root_chain":       []any{},
		"delegations":      f.root.env("release-delegations", delegates),
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "online.key")
	if err = os.WriteFile(keyFile, f.online.priv, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &V3Config{
		Audience: f.base,
		Apps: map[string]V3AppConfig{
			f.app.ID.String(): {
				Root:    base64.StdEncoding.EncodeToString(v3.Canonical(pin)),
				Minimum: 1,
				Releases: map[string]V3ReleaseConfig{
					"v3": {
						OnlineKeyID:            f.online.id,
						Signer:                 []string{exe, "-test.run=^TestV3SignerProcess$", "--", "--v3-test-signer", keyFile},
						NativeMaster:           base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32)),
						InterpreterProviderURL: provider.URL,
						InterpreterProviderToken: "div-provider",
						providerTransport:      provider.Client().Transport,
					},
				},
			},
		},
	}
	f.fault = &authorityFaultStore{Store: f.db}
	server.Config.Handler = NewRouterWithOptions(f.auth, f.fault, objects, nil, f.base, PatchDeliveryConfig{}, RouterOptions{V3: cfg})
	server.StartTLS()
	t.Cleanup(server.Close)
	f.server = server
	f.appPath = "/api/v1/apps/" + f.app.ID.String()

	buildDiversifiedPackage := func(release obj, profileID string, spkiLine string, primary []byte) (obj, []byte) {
		t.Helper()
		baseHash := v3.Hash([]byte("diversified-base-bytecode"))
		prefix := []byte(fmt.Sprintf(
			"app_id: %s\naot_patch_app_build_id: %s\nbase_url: %s\n"+
				"security_profile: hardened-diversified\nsecurity_contract_version: 3\n"+
				"toolchain_id: %s\ndiversification_profile_id: %s\n"+
				"security_development_exceptions: false\nselection_protocol: 3\n"+
				"patch_verification: strict\npatch_response_verification: required\n"+
				"deployment_trust: ios-signed-distribution\n"+
				"aot_patch_runtime_mode: dart-bytecode-interpreter\n"+
				"aot_patch_base_snapshot_hash: %s\n%s",
			f.app.ID, release["release_version"], f.base,
			release["toolchain_id"], profileID, baseHash, spkiLine,
		))
		buildDelegations := get(base64.StdEncoding.DecodeString(val(f.trust["delegations"].(obj), "payload")))
		manifest := obj{
			"schema":                     "open-shorebird.build-manifest",
			"contract_version":           3,
			"security_profile":           "hardened-diversified",
			"toolchain_id":               release["toolchain_id"],
			"diversification_profile_id": profileID,
			"development_exceptions":     false,
			"signer_key_id":              f.build.id,
			"delegations_sha256":         v3.Hash(buildDelegations),
			"config_sha256":              v3.Hash(prefix),
			"modules":                    []any{obj{"platform": "ios", "arch": "aarch64", "measurement": "sha256:" + v3.Hash([]byte("div-module"))}},
			"package_identity":           obj{"android_signing_cert_sha256": []any{}, "apple_team_ids": []any{}},
		}
		mr := v3.Canonical(manifest)
		sig := ed25519.Sign(f.build.priv, []byte("open-shorebird.build-manifest-signature.v2:"+v3.Hash(mr)))
		b64 := base64.RawURLEncoding.EncodeToString
		yaml := append(prefix, []byte("shorebird_build_manifest: v3."+b64(mr)+"."+b64(sig)+"."+b64(v3.Canonical(f.trust))+"\n")...)
		target := obj{
			"platform":           "ios",
			"arch":               "aarch64",
			"runtime_profile":    "interpreter-body",
			"base_artifact_hash": baseHash,
			"host_abi_hash":      nil,
			"manifest_sha256":    v3.Hash(mr),
			"primary":            bytesBlob(primary),
			"supplement":         nil,
		}
		return target, yaml
	}

	makeDelegation := func(release, target obj) obj {
		roles := obj{}
		history := []obj{{"role": "root", "key_id": f.root.id}, {"role": "build-manifest", "key_id": f.build.id}}
		for role, k := range map[string]testSigner{"patch-artifact": f.artifact, "online-selection": f.online} {
			x := k.entry()
			x["not_before"] = dec(now.Unix() - 3600)
			x["not_after"] = dec(now.Unix() + 3600)
			roles[role] = []any{x}
			history = append(history, obj{"key_id": k.id, "role": role})
		}
		sort.Slice(history, func(i, j int) bool { return val(history[i], "key_id") < val(history[j], "key_id") })
		return obj{
			"schema":                    "open-shorebird.update-delegation",
			"version":                   3,
			"release":                   release,
			"generation":                "1",
			"root_version":              "1",
			"root_sha256":               v3.Hash(v3.Canonical(pin)),
			"build_delegations_version": "1",
			"build_delegations_sha256":  v3.Hash(v3.Canonical(delegates)),
			"issued_at":                 dec(now.Unix() - 120),
			"expires_at":                dec(now.Unix() + 3600),
			"targets":                   []any{target},
			"roles":                     roles,
			"role_history":              history,
			"revoked_key_ids":           []any{},
		}
	}

	created := f.call(t, "POST", f.appPath+"/releases", f.owner, obj{"version": "v3", "flutter_revision": "test", "selection_protocol": 3}, 201)
	rid := fmt.Sprint(created["release"].(obj)["id"])
	f.path = f.appPath + "/releases/" + rid
	primary := []byte("hardened-diversified interpreter archive")
	pkg := f.uploadReleaseArtifact(t, f.path, "ios", "aarch64", primary)
	pkgID := fmt.Sprint(pkg["id"])

	f.release = obj{
		"app_id":                     f.app.ID.String(),
		"release_version":            "v3",
		"toolchain_id":               "sha256:" + v3.Hash([]byte("diversified-toolchain")),
		"security_profile":           "hardened-diversified",
		"diversification_profile_id": prodProfileID,
	}

	// 1. Reject single SPKI pin and duplicate SPKI pins at HTTP admission.
	for name, badSpkiLine := range map[string]string{
		"single_pin":    "update_service_spki_pins: " + pinCurrent + "\n",
		"duplicate_pin": "update_service_spki_pins: " + pinCurrent + "," + pinCurrent + "\n",
		"quoted_pins":   fmt.Sprintf("update_service_spki_pins: \"%s,%s\"\n", pinCurrent, pinBackup),
	} {
		badTarget, badYaml := buildDiversifiedPackage(f.release, prodProfileID, badSpkiLine, primary)
		badDel := makeDelegation(f.release, badTarget)
		body := obj{
			"expected_generation":        "0",
			"expected_delegation_sha256": nil,
			"trust":                      f.trust,
			"delegation":                 f.root.env("update-delegation", badDel),
			"packages": []any{obj{
				"target_id":              v3.TargetID(f.release, badTarget),
				"release_artifact_id":    pkgID,
				"supplement_artifact_id": nil,
				"compiled_yaml":          base64.StdEncoding.EncodeToString(badYaml),
			}},
		}
		f.call(t, "PUT", f.path+"/update-authority", f.owner, body, 400)
		_ = name
	}

	// 2. Reject DEVELOPMENT-ONLY diversification profile ID in production mode.
	devRelease := clone(f.release)
	devRelease["diversification_profile_id"] = devProfileID
	devTarget, devYaml := buildDiversifiedPackage(devRelease, devProfileID, "update_service_spki_pins: "+pinCurrent+","+pinBackup+"\n", primary)
	devDel := makeDelegation(devRelease, devTarget)
	devBody := obj{
		"expected_generation":        "0",
		"expected_delegation_sha256": nil,
		"trust":                      f.trust,
		"delegation":                 f.root.env("update-delegation", devDel),
		"packages": []any{obj{
			"target_id":              v3.TargetID(devRelease, devTarget),
			"release_artifact_id":    pkgID,
			"supplement_artifact_id": nil,
			"compiled_yaml":          base64.StdEncoding.EncodeToString(devYaml),
		}},
	}
	f.call(t, "PUT", f.path+"/update-authority", f.owner, devBody, 400)

	// 3. Admit valid hardened-diversified release with current + backup SPKI pins.
	var validYaml []byte
	f.target, validYaml = buildDiversifiedPackage(f.release, prodProfileID, "update_service_spki_pins: "+pinCurrent+","+pinBackup+"\n", primary)
	f.tid = v3.TargetID(f.release, f.target)
	f.delegation = makeDelegation(f.release, f.target)
	f.packageBody = obj{
		"expected_generation":        "0",
		"expected_delegation_sha256": nil,
		"trust":                      f.trust,
		"delegation":                 f.root.env("update-delegation", f.delegation),
		"packages": []any{obj{
			"target_id":              f.tid,
			"release_artifact_id":    pkgID,
			"supplement_artifact_id": nil,
			"compiled_yaml":          base64.StdEncoding.EncodeToString(validYaml),
		}},
	}
	f.call(t, "PUT", f.path+"/update-authority", f.owner, f.packageBody, 200)
	f.cas = obj{"expected_generation": "1", "expected_delegation_sha256": v3.Hash(v3.Canonical(f.delegation))}
	f.call(t, "PATCH", f.path, f.owner, f.mut(obj{"platform": "ios", "arches": []any{"aarch64"}, "status": "active"}), 200)
	f.prior = obj{"generation": "0", "delegation_sha256": nil, "epoch": "0", "grant_sha256": nil}

	// 4. Device check must reject mismatched diversification_profile_id or security_profile.
	for _, mutation := range []func(obj){
		func(q obj) { q["diversification_profile_id"] = otherProfileID },
		func(q obj) { q["diversification_profile_id"] = nil; q["security_profile"] = "hardened" },
	} {
		q := clone(f.release)
		for _, k := range []string{"platform", "arch", "runtime_profile", "base_artifact_hash", "host_abi_hash", "manifest_sha256"} {
			q[k] = f.target[k]
		}
		q["client_id_hash"] = f.client
		q["channel"] = "stable"
		q["nonce"] = uuid.NewString()
		q["prior"] = f.prior
		mutation(q)
		if got := f.call(t, "POST", "/api/v1/patches/check", "", obj{"selection_protocol": 3, "request": q}, 409); got["code"] != "scope_mismatch" {
			t.Fatalf("expected scope_mismatch for mismatched diversification profile, got %v", got)
		}
	}

	// 5. Valid device check receives signed BASE grant; enroll installation key.
	baseSelection := f.check(t, 200)
	origGrant := baseSelection["grant"].(obj)
	f.enroll(t)

	// Helper to reserve, upload, and attempt finalize of a diversified interpreter patch.
	publishInterpreterPatch := func(label string, profileInMetadata any, wantFinalize int) (string, string, string, any) {
		t.Helper()
		res := f.call(t, "POST", f.path+"/patches", f.owner, f.mut(obj{}), 200)
		pid, num := val(res, "patch_id"), val(res, "patch_number")
		stamp := time.Now().UTC().Add(20 * time.Minute)
		capTime := dec(stamp.Unix())
		plain := []byte("diversified bytecode component " + label)
		meta := obj{
			"patch_snapshot_hash": v3.Hash(plain),
			"sdk_hash":            v3.Hash([]byte("div-sdk")),
			"app_id":              f.app.ID.String(),
			"app_build_id":        "v3",
			"base_snapshot_hash":  f.target["base_artifact_hash"],
			"target_os":           "ios",
			"target_arch":         "arm64",
			"runtime_mode":        "dart-bytecode-interpreter",
			"flavor_id":           "pro",
			"license_type":        "paid",
			"offline_expires_at":  stamp.Format("2006-01-02T15:04:05") + ".000Z",
		}
		if profileInMetadata != nil {
			meta["bytecode_profile_id"] = profileInMetadata
		}
		aad := v3.Canonical(meta)
		block := get(aes.NewCipher(bytes.Repeat([]byte{0x5a}, 32)))
		gcm := get(cipher.NewGCM(block))
		nonce := randomBytes(12)
		ct := gcm.Seal(nil, nonce, plain, aad)
		enc := base64.StdEncoding.EncodeToString
		artifact := v3.Canonical(obj{
			"payload_kind":             "full-snapshot",
			"reconstructed_size":       len(plain),
			"format":                   "open-aot-vmcode-encrypted-v1",
			"metadata":                 meta,
			"encryption":               obj{"algorithm": "AES-256-GCM", "key_id": "div-interpreter-key", "nonce_base64": enc(nonce), "tag_base64": enc(ct[len(ct)-16:]), "aad_sha256": v3.Hash(aad)},
			"payload_sha256":           v3.Hash(plain),
			"encrypted_payload_base64": enc(ct[:len(ct)-16]),
		})
		transport := interpreterTestTransport(t, artifact)
		stmt := clone(f.target)
		for _, k := range []string{"primary", "supplement", "manifest_sha256"} {
			delete(stmt, k)
		}
		for k, v := range (obj{
			"schema":             "open-shorebird.patch-artifact",
			"version":            3,
			"release":            f.release,
			"target_id":          f.tid,
			"patch_number":       num,
			"variant_id":         "pro",
			"license_type":       "paid",
			"issued_at":          dec(time.Now().Unix()),
			"signer_key_id":      f.artifact.id,
			"format":             "open-aot-vmcode-encrypted-v1",
			"encryption":         "artifact-aes-256-gcm",
			"artifact_key_id":    "div-interpreter-key",
			"artifact":           bytesBlob(artifact),
			"transport":          bytesBlob(transport),
			"offline_expires_at": capTime,
		}) {
			stmt[k] = v
		}
		artPath := f.appPath + "/patches/" + pid + "/artifacts"
		rec := f.call(t, "POST", artPath, f.owner, f.mut(obj{"statement": f.artifact.env("patch-artifact", stmt)}), 200)
		f.upload(t, val(rec, "upload_url"), transport, 200)
		f.call(t, "POST", artPath+"/"+val(rec, "artifact_id")+"/finalize", f.owner, f.mut(obj{}), wantFinalize)
		return pid, num, v3.Hash(artifact), capTime
	}

	// 6. Reject missing and mismatched bytecode_profile_id on patch finalize.
	publishInterpreterPatch("missing-profile", nil, 409)
	publishInterpreterPatch("wrong-profile", otherProfileID, 409)

	// 7. Accept matching bytecode_profile_id, promote, map, assign, deliver, and redeem key.
	pid, num, artHash, capTime := publishInterpreterPatch("valid-profile", prodProfileID, 200)
	f.call(t, "POST", f.path+"/patches/"+pid+"/promote", f.owner, f.mut(obj{"action": "promote"}), 200)
	mapTarget := obj{
		"kind":            "patch",
		"patch_number":    num,
		"encryption":      "artifact-aes-256-gcm",
		"artifact_key_id": "div-interpreter-key",
		"artifact_hash":   artHash,
	}
	f.call(t, "PUT", f.path+"/variants/pro", f.owner, f.mut(obj{
		"platform":                  f.target["platform"],
		"arch":                      f.target["arch"],
		"channel":                   "stable",
		"license_type":              "paid",
		"expected_mapping_revision": "0",
		"target":                    mapTarget,
	}), 200)
	f.call(t, "POST", f.path+"/selections", f.owner, f.assignBody(origGrant, "pro", capTime), 200)

	paid := f.check(t, 200)
	if paid["delivery"] == nil {
		t.Fatal("expected signed delivery for matching hardened-diversified patch")
	}
	paidGrant := paid["grant"].(obj)
	ch := f.call(t, "POST", "/api/v1/patches/key-challenges", "", f.challengeBody("interpreter-key", paidGrant, "div-interpreter-key"), 200)["challenge"].(obj)
	keyResp := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", f.proof(t, ch), 200)
	if val(keyResp, "key") != base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32)) {
		t.Fatalf("unexpected interpreter key response: %v", keyResp)
	}

	// 8. Generation 2 renewal cannot mutate diversification_profile_id or security_profile,
	//    and clean generation 2 renewal succeeds while preserving the admitted diversified target.
	badGen2Release := clone(f.release)
	badGen2Release["diversification_profile_id"] = otherProfileID
	badGen2Del := makeDelegation(badGen2Release, f.target)
	badGen2Del["generation"] = "2"
	if got := f.call(t, "PUT", f.path+"/update-authority", f.owner, obj{
		"expected_generation":        "1",
		"expected_delegation_sha256": v3.Hash(v3.Canonical(f.delegation)),
		"trust":                      f.trust,
		"delegation":                 f.root.env("update-delegation", badGen2Del),
		"packages":                   []any{},
	}, 409); got["code"] != "scope_mismatch" {
		t.Fatalf("expected scope_mismatch when mutating diversification_profile_id in gen 2, got %v", got)
	}

	gen2Del := makeDelegation(f.release, f.target)
	gen2Del["generation"] = "2"
	gen2Del["expires_at"] = dec(now.Unix() + 7200)
	f.call(t, "PUT", f.path+"/update-authority", f.owner, obj{
		"expected_generation":        "1",
		"expected_delegation_sha256": v3.Hash(v3.Canonical(f.delegation)),
		"trust":                      f.trust,
		"delegation":                 f.root.env("update-delegation", gen2Del),
		"packages":                   []any{},
	}, 200)
}
