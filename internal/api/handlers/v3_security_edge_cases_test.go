package handlers

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/shorebird-server/internal/db"
	v3 "github.com/shorebird-server/internal/selection/v3"
	"github.com/shorebird-server/internal/storage"
)

// TestV3SecurityEdgeCases exercises negative security boundaries across:
//   - SPKI pin admission boundaries (count, scalar size, duplicates, non-canonical
//     base64 padding, CRLF/tabs/quoted/anchored YAML, dev mode, mixed private CA)
//   - Installation binding P-256 key validation and CAS revision enforcement
//   - Key-challenge & key-redemption security boundaries (expiry, sequential and
//     concurrent replay races, invalid/wrong-key/high-S proofs, binding rotation
//     and revocation, and cross-release / cross-target challenge misuse)
func TestV3SecurityEdgeCases(t *testing.T) {
	runV3SecurityEdgeCases(t, newAPIFixture(t))
}

func TestV3SecurityEdgeCasesPostgres(t *testing.T) {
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
	schema := "p5_sec_edge_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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
	runV3SecurityEdgeCases(t, newAPIFixtureForStore(t, store, ""))
}

func runV3SecurityEdgeCases(t *testing.T, api *apiFixture) {
	t.Helper()

	root := newSigner(t)
	build := newSigner(t)
	online1 := newSigner(t)
	artifact1 := newSigner(t)
	online2 := newSigner(t)
	artifact2 := newSigner(t)

	var raceBarrierActive atomic.Bool
	var raceArrived atomic.Int32
	var raceMu sync.Mutex
	var raceRelease chan struct{}

	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sec-edge-provider" || r.TLS == nil {
			w.WriteHeader(403)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		req := readObj(string(raw))
		if req["requested_key_id"] != "edge-interpreter-key" {
			w.WriteHeader(403)
			return
		}
		if raceBarrierActive.Load() {
			raceMu.Lock()
			ch := raceRelease
			raceMu.Unlock()
			if raceArrived.Add(1) >= 2 {
				select {
				case <-ch:
				default:
					close(ch)
				}
			} else {
				select {
				case <-ch:
				case <-time.After(3 * time.Second):
				}
			}
		}
		w.Write(bytes.Repeat([]byte{0x6b}, 32))
	}))
	t.Cleanup(provider.Close)

	server := httptest.NewUnstartedServer(nil)
	base := "https://" + server.Listener.Addr().String()
	objects, err := storage.NewLocalStore(t.TempDir(), base, "sec-edge-storage")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	start := now.Add(-time.Hour).Format("2006-01-02T15:04:05Z")
	end := now.Add(time.Hour).Format("2006-01-02T15:04:05Z")
	pin := obj{
		"schema":           "open-shorebird.release-root",
		"contract_version": 2,
		"version":          1,
		"threshold":        1,
		"keys":             []any{root.entry()},
		"expires_at":       end,
	}
	bk := build.entry()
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
	trust := obj{
		"schema":           "open-shorebird.release-trust",
		"contract_version": 2,
		"root_chain":       []any{},
		"delegations":      root.env("release-delegations", delegates),
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	keyFile1 := filepath.Join(tmpDir, "online1.key")
	keyFile2 := filepath.Join(tmpDir, "online2.key")
	if err = os.WriteFile(keyFile1, online1.priv, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyFile2, online2.priv, 0600); err != nil {
		t.Fatal(err)
	}

	cfg := &V3Config{
		Audience: base,
		Apps: map[string]V3AppConfig{
			api.app.ID.String(): {
				Root:    base64.StdEncoding.EncodeToString(v3.Canonical(pin)),
				Minimum: 1,
				Releases: map[string]V3ReleaseConfig{
					"v3": {
						OnlineKeyID:              online1.id,
						Signer:                   []string{exe, "-test.run=^TestV3SignerProcess$", "--", "--v3-test-signer", keyFile1},
						NativeMaster:             base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, 32)),
						InterpreterProviderURL:   provider.URL,
						InterpreterProviderToken: "sec-edge-provider",
						providerTransport:        provider.Client().Transport,
					},
					"v3-other": {
						OnlineKeyID:              online2.id,
						Signer:                   []string{exe, "-test.run=^TestV3SignerProcess$", "--", "--v3-test-signer", keyFile2},
						NativeMaster:             base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32)),
						InterpreterProviderURL:   provider.URL,
						InterpreterProviderToken: "sec-edge-provider",
						providerTransport:        provider.Client().Transport,
					},
				},
			},
		},
	}

	fault := &authorityFaultStore{Store: api.db}
	server.Config.Handler = NewRouterWithOptions(api.auth, fault, objects, nil, base, PatchDeliveryConfig{}, RouterOptions{V3: cfg})
	server.StartTLS()
	t.Cleanup(server.Close)

	f := &serviceFixture{
		apiFixture: api,
		fault:      fault,
		base:       base,
		root:       root,
		build:      build,
		online:     online1,
		artifact:   artifact1,
		trust:      trust,
		client:     v3.Hash([]byte("sec-edge-client-install")),
		appPath:    "/api/v1/apps/" + api.app.ID.String(),
	}
	f.server = server
	f.objects = objects

	makeSpkiPin := func(b byte) string {
		return "sha256/" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
	}
	updateCADER := get(os.ReadFile("../../../testdata/first-party-tls/certificates/update-ca.der"))
	updateCAB64 := base64.StdEncoding.EncodeToString(updateCADER)

	buildPackage := func(release obj, platform, arch, runtimeProfile, deployTrust string, devExceptions any, extraLines string, primary []byte) (obj, []byte) {
		t.Helper()
		baseHash := v3.Hash([]byte("base-" + platform + "-" + arch + "-" + val(release, "release_version")))
		contractVer := 2
		profileLine := ""
		if release["security_profile"] == "hardened-diversified" {
			contractVer = 3
			profileLine = fmt.Sprintf("diversification_profile_id: %s\n", release["diversification_profile_id"])
		}
		devLine := ""
		manifestDev := false
		if devExceptions != nil {
			devBool := devExceptions.(bool)
			manifestDev = devBool
			devLine = fmt.Sprintf("security_development_exceptions: %t\n", devBool)
		}
		runtimeLines := ""
		if runtimeProfile != "native-aot" {
			runtimeLines = fmt.Sprintf("aot_patch_runtime_mode: dart-bytecode-interpreter\naot_patch_base_snapshot_hash: %s\n", baseHash)
		}
		prefix := []byte(fmt.Sprintf(
			"app_id: %s\naot_patch_app_build_id: %s\nbase_url: %s\n"+
				"security_profile: %s\nsecurity_contract_version: %d\n"+
				"toolchain_id: %s\n%s%sselection_protocol: 3\n"+
				"patch_verification: strict\npatch_response_verification: required\n"+
				"deployment_trust: %s\n%s%s",
			f.app.ID, release["release_version"], f.base,
			release["security_profile"], contractVer,
			release["toolchain_id"], profileLine, devLine,
			deployTrust, runtimeLines, extraLines,
		))
		buildDelegations := get(base64.StdEncoding.DecodeString(val(trust["delegations"].(obj), "payload")))
		manifest := obj{
			"schema":                 "open-shorebird.build-manifest",
			"contract_version":       contractVer,
			"security_profile":       release["security_profile"],
			"toolchain_id":           release["toolchain_id"],
			"development_exceptions": manifestDev,
			"signer_key_id":          build.id,
			"delegations_sha256":     v3.Hash(buildDelegations),
			"config_sha256":          v3.Hash(prefix),
			"modules":                []any{obj{"platform": platform, "arch": arch, "measurement": "sha256:" + v3.Hash([]byte("mod-"+platform+"-"+arch))}},
			"package_identity":       obj{"android_signing_cert_sha256": []any{}, "apple_team_ids": []any{}},
		}
		if contractVer == 3 {
			manifest["diversification_profile_id"] = release["diversification_profile_id"]
		}
		mr := v3.Canonical(manifest)
		sig := ed25519.Sign(build.priv, []byte("open-shorebird.build-manifest-signature.v2:"+v3.Hash(mr)))
		b64 := base64.RawURLEncoding.EncodeToString
		yamlBytes := append(prefix, []byte(fmt.Sprintf("shorebird_build_manifest: v%d.%s.%s.%s\n", contractVer, b64(mr), b64(sig), b64(v3.Canonical(trust))))...)
		target := obj{
			"platform":           platform,
			"arch":               arch,
			"runtime_profile":    runtimeProfile,
			"base_artifact_hash": baseHash,
			"host_abi_hash":      nil,
			"manifest_sha256":    v3.Hash(mr),
			"primary":            bytesBlob(primary),
			"supplement":         nil,
		}
		return target, yamlBytes
	}

	makeDelegation := func(release obj, targets []any, artSigner, onlSigner testSigner) obj {
		roles := obj{}
		history := []obj{{"role": "root", "key_id": root.id}, {"role": "build-manifest", "key_id": build.id}}
		for role, k := range map[string]testSigner{"patch-artifact": artSigner, "online-selection": onlSigner} {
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
			"targets":                   targets,
			"roles":                     roles,
			"role_history":              history,
			"revoked_key_ids":           []any{},
		}
	}

	signProof := func(t *testing.T, priv *ecdsa.PrivateKey, ch obj, highS bool, domainPrefix string) obj {
		t.Helper()
		sum := sha256.Sum256(append([]byte(domainPrefix), v3.Canonical(ch)...))
		r, s, e := ecdsa.Sign(rand.Reader, priv, sum[:])
		if e != nil {
			t.Fatal(e)
		}
		half := new(big.Int).Rsh(new(big.Int).Set(priv.Params().N), 1)
		if highS {
			if s.Cmp(half) <= 0 {
				s.Sub(priv.Params().N, s)
			}
		} else {
			if s.Cmp(half) > 0 {
				s.Sub(priv.Params().N, s)
			}
		}
		var sig [64]byte
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return obj{"version": 3, "proof": base64.StdEncoding.EncodeToString(sig[:]), "challenge": ch}
	}

	// Create release 1 ("v3") with two targets: ios/aarch64 (interpreter) and linux/x86_64 (native-aot).
	created1 := f.call(t, "POST", f.appPath+"/releases", f.owner, obj{"version": "v3", "flutter_revision": "test", "selection_protocol": 3}, 201)
	rid1 := fmt.Sprint(created1["release"].(obj)["id"])
	f.path = f.appPath + "/releases/" + rid1
	iosPrimary := []byte("security-edge-cases ios interpreter archive")
	linuxPrimary := []byte("security-edge-cases linux native archive")
	iosPkg := f.uploadReleaseArtifact(t, f.path, "ios", "aarch64", iosPrimary)
	iosPkgID := fmt.Sprint(iosPkg["id"])
	linuxPkg := f.uploadReleaseArtifact(t, f.path, "linux", "x86_64", linuxPrimary)
	linuxPkgID := fmt.Sprint(linuxPkg["id"])

	f.release = obj{
		"app_id":                     f.app.ID.String(),
		"release_version":            "v3",
		"toolchain_id":               "sha256:" + v3.Hash([]byte("sec-edge-toolchain")),
		"security_profile":           "hardened",
		"diversification_profile_id": nil,
	}

	// --- 1. SPKI pin boundary rules at HTTP admission ---
	var iosTarget, linuxTarget obj
	var iosYaml, linuxYaml []byte
	var eightPins []string
	for i := byte(1); i <= 8; i++ {
		eightPins = append(eightPins, makeSpkiPin(i))
	}
	ninePins := append(append([]string(nil), eightPins...), makeSpkiPin(9))
	tenPins := append(append([]string(nil), ninePins...), makeSpkiPin(10)) // 519 bytes > 512

	t.Run("spki_pin_boundaries", func(t *testing.T) {
		pin1, pin2 := eightPins[0], eightPins[1]
		zeroCanon := base64.StdEncoding.EncodeToString(make([]byte, 32))
		nonCanonPadPin := "sha256/" + zeroCanon[:42] + "B="
		missingPadPin := "sha256/" + zeroCanon[:43]
		oversizeScalar := pin1 + "," + pin2 + strings.Repeat("A", 513-len(pin1)-1-len(pin2))

		rejectCases := []struct {
			name       string
			devEx      any
			deploy     string
			extraLines string
			wantStatus int
		}{
			{"single_pin", false, "ios-signed-distribution", "update_service_spki_pins: " + pin1 + "\n", 400},
			{"nine_pins", false, "ios-signed-distribution", "update_service_spki_pins: " + strings.Join(ninePins, ",") + "\n", 400},
			{"ten_pins_over_512", false, "ios-signed-distribution", "update_service_spki_pins: " + strings.Join(tenPins, ",") + "\n", 400},
			{"scalar_over_512", false, "ios-signed-distribution", "update_service_spki_pins: " + oversizeScalar + "\n", 400},
			{"duplicate_pin", false, "ios-signed-distribution", "update_service_spki_pins: " + pin1 + "," + pin1 + "\n", 400},
			{"non_canonical_b64_padding", false, "ios-signed-distribution", "update_service_spki_pins: " + nonCanonPadPin + "," + pin2 + "\n", 400},
			{"missing_b64_padding", false, "ios-signed-distribution", "update_service_spki_pins: " + missingPadPin + "," + pin2 + "\n", 400},
			{"crlf_line_ending", false, "ios-signed-distribution", "update_service_spki_pins: " + pin1 + "," + pin2 + "\r\n", 400},
			{"tab_after_colon", false, "ios-signed-distribution", "update_service_spki_pins:\t" + pin1 + "," + pin2 + "\n", 400},
			{"trailing_tab", false, "ios-signed-distribution", "update_service_spki_pins: " + pin1 + "," + pin2 + "\t\n", 400},
			{"double_quoted_value", false, "ios-signed-distribution", fmt.Sprintf("update_service_spki_pins: \"%s,%s\"\n", pin1, pin2), 400},
			{"single_quoted_value", false, "ios-signed-distribution", fmt.Sprintf("update_service_spki_pins: '%s,%s'\n", pin1, pin2), 400},
			{"quoted_key", false, "ios-signed-distribution", fmt.Sprintf("\"update_service_spki_pins\": %s,%s\n", pin1, pin2), 400},
			{"anchored_value", false, "ios-signed-distribution", "update_service_spki_pins: &pins " + pin1 + "," + pin2 + "\n", 400},
			{"anchored_key", false, "ios-signed-distribution", "&pk update_service_spki_pins: " + pin1 + "," + pin2 + "\n", 400},
			{"alias_value", false, "ios-signed-distribution", "aux_pins: &pins " + pin1 + "," + pin2 + "\nupdate_service_spki_pins: *pins\n", 400},
			{"dev_exceptions_true_with_pins", true, "development-fixture", "update_service_spki_pins: " + pin1 + "," + pin2 + "\n", 409},
			{"dev_exceptions_omitted_with_pins", nil, "ios-signed-distribution", "update_service_spki_pins: " + pin1 + "," + pin2 + "\n", 409},
			{"mixed_valid_ca_and_single_pin", false, "ios-signed-distribution", "update_service_ca_der: " + updateCAB64 + "\nupdate_service_spki_pins: " + pin1 + "\n", 400},
			{"mixed_valid_ca_and_nine_pins", false, "ios-signed-distribution", "update_service_ca_der: " + updateCAB64 + "\nupdate_service_spki_pins: " + strings.Join(ninePins, ",") + "\n", 400},
			{"mixed_valid_ca_and_dup_pins", false, "ios-signed-distribution", "update_service_ca_der: " + updateCAB64 + "\nupdate_service_spki_pins: " + pin1 + "," + pin1 + "\n", 400},
		}

		for _, tc := range rejectCases {
			t.Run(tc.name, func(t *testing.T) {
				badTarget, badYaml := buildPackage(f.release, "ios", "aarch64", "interpreter-body", tc.deploy, tc.devEx, tc.extraLines, iosPrimary)
				badDel := makeDelegation(f.release, []any{badTarget}, artifact1, online1)
				body := obj{
					"expected_generation":        "0",
					"expected_delegation_sha256": nil,
					"trust":                      trust,
					"delegation":                 root.env("update-delegation", badDel),
					"packages": []any{obj{
						"target_id":              v3.TargetID(f.release, badTarget),
						"release_artifact_id":    iosPkgID,
						"supplement_artifact_id": nil,
						"compiled_yaml":          base64.StdEncoding.EncodeToString(badYaml),
					}},
				}
				f.call(t, "PUT", f.path+"/update-authority", f.owner, body, tc.wantStatus)
			})
		}

		// Accept valid private CA + 8 distinct canonical SPKI pins on ios/aarch64
		// alongside linux/x86_64 native-aot target in the same release.
		validTLSExtra := "update_service_ca_der: " + updateCAB64 + "\nupdate_service_spki_pins: " + strings.Join(eightPins, ",") + "\n"
		iosTarget, iosYaml = buildPackage(f.release, "ios", "aarch64", "interpreter-body", "ios-signed-distribution", false, validTLSExtra, iosPrimary)
		linuxTarget, linuxYaml = buildPackage(f.release, "linux", "x86_64", "native-aot", "linux-protected-deployment", false, validTLSExtra, linuxPrimary)
		f.target = iosTarget
		f.tid = v3.TargetID(f.release, iosTarget)
		linuxTid := v3.TargetID(f.release, linuxTarget)

		f.delegation = makeDelegation(f.release, []any{iosTarget, linuxTarget}, artifact1, online1)
		f.packageBody = obj{
			"expected_generation":        "0",
			"expected_delegation_sha256": nil,
			"trust":                      trust,
			"delegation":                 root.env("update-delegation", f.delegation),
			"packages": []any{
				obj{
					"target_id":              f.tid,
					"release_artifact_id":    iosPkgID,
					"supplement_artifact_id": nil,
					"compiled_yaml":          base64.StdEncoding.EncodeToString(iosYaml),
				},
				obj{
					"target_id":              linuxTid,
					"release_artifact_id":    linuxPkgID,
					"supplement_artifact_id": nil,
					"compiled_yaml":          base64.StdEncoding.EncodeToString(linuxYaml),
				},
			},
		}
		f.call(t, "PUT", f.path+"/update-authority", f.owner, f.packageBody, 200)
		f.cas = obj{"expected_generation": "1", "expected_delegation_sha256": v3.Hash(v3.Canonical(f.delegation))}
		f.call(t, "PATCH", f.path, f.owner, f.mut(obj{"platform": "ios", "arches": []any{"aarch64"}, "status": "active"}), 200)
		f.call(t, "PATCH", f.path, f.owner, f.mut(obj{"platform": "linux", "arches": []any{"x86_64"}, "status": "active"}), 200)
		f.prior = obj{"generation": "0", "delegation_sha256": nil, "epoch": "0", "grant_sha256": nil}
	})

	// --- 2. Installation binding P-256 key validation & CAS revision boundaries ---
	bindKey1 := get(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	bindPoint1 := elliptic.Marshal(elliptic.P256(), bindKey1.X, bindKey1.Y)
	bindPub1 := base64.StdEncoding.EncodeToString(bindPoint1)

	bindKey2 := get(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	bindPoint2 := elliptic.Marshal(elliptic.P256(), bindKey2.X, bindKey2.Y)
	bindPub2 := base64.StdEncoding.EncodeToString(bindPoint2)

	t.Run("installation_binding_p256_validation", func(t *testing.T) {
		bindPath := f.path + "/installation-bindings/" + f.client
		makeBindBody := func(pubKey, expectedRev string) obj {
			b := f.mut(obj{
				"target_id":                 f.tid,
				"subject_ref":               "edge-subject",
				"entitlement_revision":      "1",
				"public_key":                pubKey,
				"expected_binding_revision": expectedRev,
			})
			delete(b, "version")
			return b
		}

		// Compressed 33-byte SEC1 key.
		compressed33 := elliptic.MarshalCompressed(elliptic.P256(), bindKey1.X, bindKey1.Y)
		compressedPadded65 := append(append([]byte(nil), compressed33...), make([]byte, 32)...)

		// Point at infinity encodings (0x00 || 0*64 and 0x04 || 0*64).
		infinityZero := make([]byte, 65)
		infinityUncompressed := make([]byte, 65)
		infinityUncompressed[0] = 0x04

		// Off-curve point (valid uncompressed point with flipped LSB of Y).
		offCurve := append([]byte(nil), bindPoint1...)
		offCurve[64] ^= 0x01

		// Non-reduced coordinates (X >= P, Y >= P).
		overField := append([]byte{0x04}, bytes.Repeat([]byte{0xff}, 64)...)

		// Non-canonical base64 padding on valid 65-byte point (index 86 has 2 trailing pad bits).
		const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		idx86 := strings.IndexByte(b64Alphabet, bindPub1[86])
		if idx86 < 0 || idx86&3 != 0 {
			t.Fatalf("unexpected canonical char at index 86: %q", bindPub1[86])
		}
		nonCanonB64 := bindPub1[:86] + string(b64Alphabet[idx86|1]) + "="
		missingPadB64 := bindPub1[:87]

		badKeys := []struct {
			name       string
			pubKey     string
			wantStatus int
			wantCode   string
		}{
			{"compressed_33_byte_sec1", base64.StdEncoding.EncodeToString(compressed33), 400, "malformed"},
			{"compressed_padded_to_65", base64.StdEncoding.EncodeToString(compressedPadded65), 403, "challenge_invalid"},
			{"point_at_infinity_zero_prefix", base64.StdEncoding.EncodeToString(infinityZero), 403, "challenge_invalid"},
			{"point_at_infinity_origin", base64.StdEncoding.EncodeToString(infinityUncompressed), 403, "challenge_invalid"},
			{"off_curve_point", base64.StdEncoding.EncodeToString(offCurve), 403, "challenge_invalid"},
			{"non_reduced_field_coords", base64.StdEncoding.EncodeToString(overField), 403, "challenge_invalid"},
			{"wrong_length_32_bytes", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x04}, 32)), 400, "malformed"},
			{"wrong_length_64_bytes", base64.StdEncoding.EncodeToString(bindPoint1[:64]), 400, "malformed"},
			{"wrong_length_66_bytes", base64.StdEncoding.EncodeToString(append(append([]byte(nil), bindPoint1...), 0x00)), 400, "malformed"},
			{"empty_key", "", 400, "malformed"},
			{"non_canonical_b64_padding", nonCanonB64, 400, "malformed"},
			{"missing_b64_padding", missingPadB64, 400, "malformed"},
		}
		for _, tc := range badKeys {
			t.Run(tc.name, func(t *testing.T) {
				got := f.call(t, "PUT", bindPath, f.owner, makeBindBody(tc.pubKey, "0"), tc.wantStatus)
				if got["code"] != tc.wantCode {
					t.Fatalf("%s: got code %v, want %s", tc.name, got["code"], tc.wantCode)
				}
			})
		}

		// Initial binding requires expected_binding_revision == "0".
		if got := f.call(t, "PUT", bindPath, f.owner, makeBindBody(bindPub1, "1"), 409); got["code"] != "selection_conflict" {
			t.Fatalf("expected selection_conflict for initial binding with rev 1, got %v", got)
		}

		// Valid initial binding succeeds at revision 1.
		rec1 := f.call(t, "PUT", bindPath, f.owner, makeBindBody(bindPub1, "0"), 200)
		if rec1["binding_revision"] != "1" {
			t.Fatalf("expected binding_revision 1, got %v", rec1)
		}

		// Replacement without matching expected_binding_revision must fail.
		for _, wrongRev := range []string{"0", "2"} {
			if got := f.call(t, "PUT", bindPath, f.owner, makeBindBody(bindPub2, wrongRev), 409); got["code"] != "selection_conflict" {
				t.Fatalf("expected selection_conflict for wrong expected_binding_revision %s, got %v", wrongRev, got)
			}
		}

		// Replacement with matching expected_binding_revision == "1" succeeds at revision 2.
		rec2 := f.call(t, "PUT", bindPath, f.owner, makeBindBody(bindPub2, "1"), 200)
		if rec2["binding_revision"] != "2" {
			t.Fatalf("expected binding_revision 2, got %v", rec2)
		}
	})

	// --- 3. Challenge & redemption security boundaries ---
	t.Run("challenge_and_redemption_boundaries", func(t *testing.T) {
		ctx := context.Background()
		rel1Row := get(f.db.GetReleaseByAppIDAndVersion(ctx, f.app.ID, "v3"))

		// Enroll bindKey2 (currently pending at revision 2 on iosTarget).
		f.install = bindKey2
		f.public = bindPub2
		f.kid = "p256-sha256:" + v3.Hash(bindPoint2)
		enrollCh := f.call(t, "POST", "/api/v1/patches/key-challenges", "", f.challengeBody("enroll", nil, f.kid), 200)["challenge"].(obj)
		f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, bindKey2, enrollCh, false, "open-shorebird.install-proof.v3:"), 200)

		// Publish, promote, map, and assign an interpreter patch on iosTarget.
		baseGrant := f.check(t, 200)["grant"].(obj)
		res := f.call(t, "POST", f.path+"/patches", f.owner, f.mut(obj{}), 200)
		pid, pnum := val(res, "patch_id"), val(res, "patch_number")
		stamp := time.Now().UTC().Add(20 * time.Minute)
		capTime := dec(stamp.Unix())
		plain := []byte("security-edge-cases interpreter payload")
		meta := obj{
			"patch_snapshot_hash": v3.Hash(plain),
			"sdk_hash":            v3.Hash([]byte("edge-sdk")),
			"app_id":              f.app.ID.String(),
			"app_build_id":        "v3",
			"base_snapshot_hash":  iosTarget["base_artifact_hash"],
			"target_os":           "ios",
			"target_arch":         "arm64",
			"runtime_mode":        "dart-bytecode-interpreter",
			"flavor_id":           "pro",
			"license_type":        "paid",
			"offline_expires_at":  stamp.Format("2006-01-02T15:04:05") + ".000Z",
		}
		aad := v3.Canonical(meta)
		gcm := get(cipher.NewGCM(get(aes.NewCipher(bytes.Repeat([]byte{0x6b}, 32)))))
		nonce := randomBytes(12)
		ct := gcm.Seal(nil, nonce, plain, aad)
		enc := base64.StdEncoding.EncodeToString
		artifact := v3.Canonical(obj{
			"payload_kind":             "full-snapshot",
			"reconstructed_size":       len(plain),
			"format":                   "open-aot-vmcode-encrypted-v1",
			"metadata":                 meta,
			"encryption":               obj{"algorithm": "AES-256-GCM", "key_id": "edge-interpreter-key", "nonce_base64": enc(nonce), "tag_base64": enc(ct[len(ct)-16:]), "aad_sha256": v3.Hash(aad)},
			"payload_sha256":           v3.Hash(plain),
			"encrypted_payload_base64": enc(ct[:len(ct)-16]),
		})
		transport := interpreterTestTransport(t, artifact)
		stmt := clone(iosTarget)
		for _, k := range []string{"primary", "supplement", "manifest_sha256"} {
			delete(stmt, k)
		}
		for k, v := range (obj{
			"schema":             "open-shorebird.patch-artifact",
			"version":            3,
			"release":            f.release,
			"target_id":          f.tid,
			"patch_number":       pnum,
			"variant_id":         "pro",
			"license_type":       "paid",
			"issued_at":          dec(time.Now().Unix()),
			"signer_key_id":      artifact1.id,
			"format":             "open-aot-vmcode-encrypted-v1",
			"encryption":         "artifact-aes-256-gcm",
			"artifact_key_id":    "edge-interpreter-key",
			"artifact":           bytesBlob(artifact),
			"transport":          bytesBlob(transport),
			"offline_expires_at": capTime,
		}) {
			stmt[k] = v
		}
		artPath := f.appPath + "/patches/" + pid + "/artifacts"
		artRec := f.call(t, "POST", artPath, f.owner, f.mut(obj{"statement": artifact1.env("patch-artifact", stmt)}), 200)
		f.upload(t, val(artRec, "upload_url"), transport, 200)
		f.call(t, "POST", artPath+"/"+val(artRec, "artifact_id")+"/finalize", f.owner, f.mut(obj{}), 200)
		f.call(t, "POST", f.path+"/patches/"+pid+"/promote", f.owner, f.mut(obj{"action": "promote"}), 200)
		f.call(t, "PUT", f.path+"/variants/pro", f.owner, f.mut(obj{
			"platform":                  "ios",
			"arch":                      "aarch64",
			"channel":                   "stable",
			"license_type":              "paid",
			"expected_mapping_revision": "0",
			"target": obj{
				"kind":            "patch",
				"patch_number":    pnum,
				"encryption":      "artifact-aes-256-gcm",
				"artifact_key_id": "edge-interpreter-key",
				"artifact_hash":   v3.Hash(artifact),
			},
		}), 200)
		f.call(t, "POST", f.path+"/selections", f.owner, f.assignBody(baseGrant, "pro", capTime), 200)
		paid := f.check(t, 200)
		paidGrant := paid["grant"].(obj)

		issueKeyChallenge := func(t *testing.T, grant obj) obj {
			t.Helper()
			return f.call(t, "POST", "/api/v1/patches/key-challenges", "", f.challengeBody("interpreter-key", grant, "edge-interpreter-key"), 200)["challenge"].(obj)
		}

		// 3a. Expired challenge (expires_at <= now) AND far-future challenge (expires_at > now+60) rejected.
		t.Run("expired_and_out_of_window_challenge", func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				offset int64
			}{
				{"expired_past", -1},
				{"expired_exact_now", 0},
				{"far_future_beyond_60s", 120},
			} {
				ch := issueKeyChallenge(t, paidGrant)
				origDigest := v3.Hash(v3.Canonical(ch))
				newExp := time.Now().Unix() + tc.offset
				mutated := clone(ch)
				mutated["expires_at"] = dec(newExp)
				newDigest := v3.Hash(v3.Canonical(mutated))
				if err := f.db.AuthorityTransaction(ctx, rel1Row.ID, func(tx *db.AuthorityTx) error {
					var raw string
					if err := tx.Row(`SELECT document FROM v3_challenges WHERE release_id=$1 AND digest=$2`, rel1Row.ID, origDigest).Scan(&raw); err != nil {
						return err
					}
					stored := readObj(raw)
					stored["challenge"] = mutated
					return tx.Exec(`UPDATE v3_challenges SET digest=$1, expires=$2, document=$3 WHERE release_id=$4 AND digest=$5`, newDigest, newExp, data(stored), rel1Row.ID, origDigest)
				}); err != nil {
					t.Fatal(err)
				}
				proof := signProof(t, bindKey2, mutated, false, "open-shorebird.install-proof.v3:")
				if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proof, 403); got["code"] != "challenge_invalid" {
					t.Fatalf("%s: expected challenge_invalid, got %v", tc.name, got)
				}
			}
		})

		// 3b. Wrong proof signature, high-S malleable signature, wrong domain, wrong installation key.
		t.Run("wrong_proof_and_wrong_key", func(t *testing.T) {
			ch := issueKeyChallenge(t, paidGrant)
			wrongKey := get(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))

			// Signed with wrong P-256 private key.
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, wrongKey, ch, false, "open-shorebird.install-proof.v3:"), 403); got["code"] != "challenge_invalid" {
				t.Fatalf("wrong key: expected challenge_invalid, got %v", got)
			}
			// High-S malleable ECDSA signature from the right key.
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, bindKey2, ch, true, "open-shorebird.install-proof.v3:"), 403); got["code"] != "challenge_invalid" {
				t.Fatalf("high-S signature: expected challenge_invalid, got %v", got)
			}
			// Wrong domain separation prefix.
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, bindKey2, ch, false, "open-shorebird.wrong-domain.v3:"), 403); got["code"] != "challenge_invalid" {
				t.Fatalf("wrong domain: expected challenge_invalid, got %v", got)
			}
			// Corrupted signature byte.
			validProof := signProof(t, bindKey2, ch, false, "open-shorebird.install-proof.v3:")
			sigBytes := get(base64.StdEncoding.DecodeString(val(validProof, "proof")))
			sigBytes[0] ^= 0x80
			corrupted := clone(validProof)
			corrupted["proof"] = base64.StdEncoding.EncodeToString(sigBytes)
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", corrupted, 403); got["code"] != "challenge_invalid" {
				t.Fatalf("corrupted signature: expected challenge_invalid, got %v", got)
			}
			// Tampered challenge nonce signed with right key.
			tamperedCh := clone(ch)
			tamperedCh["nonce"] = base64.StdEncoding.EncodeToString(randomBytes(32))
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, bindKey2, tamperedCh, false, "open-shorebird.install-proof.v3:"), 403); got["code"] != "challenge_invalid" {
				t.Fatalf("tampered nonce: expected challenge_invalid, got %v", got)
			}

			// Valid low-S proof from the bound key still succeeds once, then replay is rejected.
			okResp := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", validProof, 200)
			if val(okResp, "key") != base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x6b}, 32)) {
				t.Fatalf("unexpected key: %v", okResp)
			}
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", validProof, 403); got["code"] != "challenge_invalid" {
				t.Fatalf("sequential replay: expected challenge_invalid, got %v", got)
			}
		})

		// 3c. Concurrent double-redemption race: strictly 1 succeeds (200) and 1 fails (403).
		t.Run("concurrent_double_redemption_race", func(t *testing.T) {
			ch := issueKeyChallenge(t, paidGrant)
			proof := signProof(t, bindKey2, ch, false, "open-shorebird.install-proof.v3:")

			// Hold both goroutines inside the provider so BOTH pass Tx1 and race at Tx2.
			raceMu.Lock()
			raceRelease = make(chan struct{})
			raceMu.Unlock()
			raceArrived.Store(0)
			raceBarrierActive.Store(true)
			defer raceBarrierActive.Store(false)

			codes, responses := f.parallel(t, "POST", "/api/v1/patches/key-redemptions", "", proof, 2)
			sorted := append([]int(nil), codes...)
			sort.Ints(sorted)
			if !slices.Equal(sorted, []int{200, 403}) {
				t.Fatalf("concurrent double-redemption expected strictly [200, 403], got %v (%v)", codes, responses)
			}
			winIdx := slices.Index(codes, 200)
			loseIdx := 1 - winIdx
			if val(responses[winIdx], "key") != base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x6b}, 32)) {
				t.Fatalf("winner did not receive expected key: %v", responses[winIdx])
			}
			if responses[loseIdx]["code"] != "challenge_invalid" {
				t.Fatalf("loser expected challenge_invalid, got %v", responses[loseIdx])
			}
			// Subsequent replay also rejected.
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proof, 403); got["code"] != "challenge_invalid" {
				t.Fatalf("post-race replay expected challenge_invalid, got %v", got)
			}
		})

		// 3d. Cross-target and cross-release challenge misuse.
		t.Run("cross_target_and_cross_release_misuse", func(t *testing.T) {
			linuxTid := v3.TargetID(f.release, linuxTarget)

			// Bind & enroll the SAME key on linuxTarget (second target in release 1) so key matches.
			bindLinux := f.mut(obj{
				"target_id":                 linuxTid,
				"subject_ref":               "edge-subject",
				"entitlement_revision":      "1",
				"public_key":                bindPub2,
				"expected_binding_revision": "0",
			})
			delete(bindLinux, "version")
			f.call(t, "PUT", f.path+"/installation-bindings/"+f.client, f.owner, bindLinux, 200)
			linuxEnrollReq := f.challengeBody("enroll", nil, f.kid)
			linuxEnrollReq["target_id"] = linuxTid
			linuxEnrollCh := f.call(t, "POST", "/api/v1/patches/key-challenges", "", linuxEnrollReq, 200)["challenge"].(obj)
			f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, bindKey2, linuxEnrollCh, false, "open-shorebird.install-proof.v3:"), 200)

			// Cross-target challenge request: ask for linuxTarget using iosTarget's paidGrant.
			crossTargetReq := f.challengeBody("interpreter-key", paidGrant, "edge-interpreter-key")
			crossTargetReq["target_id"] = linuxTid
			if got := f.call(t, "POST", "/api/v1/patches/key-challenges", "", crossTargetReq, 403); got["code"] != "entitlement_denied" {
				t.Fatalf("cross-target challenge request expected entitlement_denied, got %v", got)
			}

			// Wrong action for target runtime profile (native-key against interpreter target).
			wrongActionReq := f.challengeBody("native-key", paidGrant, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x12}, 12)))
			if got := f.call(t, "POST", "/api/v1/patches/key-challenges", "", wrongActionReq, 403); got["code"] != "entitlement_denied" {
				t.Fatalf("wrong action challenge request expected entitlement_denied, got %v", got)
			}

			// Issue valid challenge on iosTarget, mutate target_id to linuxTid, sign with bound key -> reject.
			chIOS := issueKeyChallenge(t, paidGrant)
			swappedTarget := clone(chIOS)
			swappedTarget["target_id"] = linuxTid
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, bindKey2, swappedTarget, false, "open-shorebird.install-proof.v3:"), 403); got["code"] != "challenge_invalid" {
				t.Fatalf("cross-target redemption expected challenge_invalid, got %v", got)
			}

			// Create & activate a second release ("v3-other") on the same app with the same client & key bound.
			created2 := f.call(t, "POST", f.appPath+"/releases", f.owner, obj{"version": "v3-other", "flutter_revision": "test", "selection_protocol": 3}, 201)
			rel2Path := f.appPath + "/releases/" + fmt.Sprint(created2["release"].(obj)["id"])
			rel2Primary := []byte("security-edge-cases release2 ios archive")
			rel2Pkg := f.uploadReleaseArtifact(t, rel2Path, "ios", "aarch64", rel2Primary)
			rel2 := clone(f.release)
			rel2["release_version"] = "v3-other"
			rel2Target, rel2Yaml := buildPackage(rel2, "ios", "aarch64", "interpreter-body", "ios-signed-distribution", false, "", rel2Primary)
			rel2Tid := v3.TargetID(rel2, rel2Target)
			rel2Del := makeDelegation(rel2, []any{rel2Target}, artifact2, online2)
			f.call(t, "PUT", rel2Path+"/update-authority", f.owner, obj{
				"expected_generation":        "0",
				"expected_delegation_sha256": nil,
				"trust":                      trust,
				"delegation":                 root.env("update-delegation", rel2Del),
				"packages": []any{obj{
					"target_id":              rel2Tid,
					"release_artifact_id":    fmt.Sprint(rel2Pkg["id"]),
					"supplement_artifact_id": nil,
					"compiled_yaml":          base64.StdEncoding.EncodeToString(rel2Yaml),
				}},
			}, 200)
			rel2Cas := obj{"expected_generation": "1", "expected_delegation_sha256": v3.Hash(v3.Canonical(rel2Del))}
			rel2Mut := func(extra obj) obj {
				m := clone(rel2Cas)
				m["version"] = 3
				m["request_id"] = uuid.NewString()
				for k, v := range extra {
					m[k] = v
				}
				return m
			}
			f.call(t, "PATCH", rel2Path, f.owner, rel2Mut(obj{"platform": "ios", "arches": []any{"aarch64"}, "status": "active"}), 200)
			bindRel2 := rel2Mut(obj{
				"target_id":                 rel2Tid,
				"subject_ref":               "edge-subject",
				"entitlement_revision":      "1",
				"public_key":                bindPub2,
				"expected_binding_revision": "0",
			})
			delete(bindRel2, "version")
			f.call(t, "PUT", rel2Path+"/installation-bindings/"+f.client, f.owner, bindRel2, 200)
			rel2EnrollReq := f.challengeBody("enroll", nil, f.kid)
			rel2EnrollReq["release_version"] = "v3-other"
			rel2EnrollReq["target_id"] = rel2Tid
			rel2EnrollCh := f.call(t, "POST", "/api/v1/patches/key-challenges", "", rel2EnrollReq, 200)["challenge"].(obj)
			f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, bindKey2, rel2EnrollCh, false, "open-shorebird.install-proof.v3:"), 200)

			// Cross-release challenge request: release 2 with release 1's target_id.
			crossRelReq1 := f.challengeBody("interpreter-key", paidGrant, "edge-interpreter-key")
			crossRelReq1["release_version"] = "v3-other"
			if got := f.call(t, "POST", "/api/v1/patches/key-challenges", "", crossRelReq1, 403); got["code"] != "entitlement_denied" {
				t.Fatalf("cross-release challenge with rel1 target expected entitlement_denied, got %v", got)
			}
			// Cross-release challenge request: release 2 with rel2 target_id but rel1 grant_sha256.
			crossRelReq2 := clone(crossRelReq1)
			crossRelReq2["target_id"] = rel2Tid
			if got := f.call(t, "POST", "/api/v1/patches/key-challenges", "", crossRelReq2, 403); got["code"] != "entitlement_denied" {
				t.Fatalf("cross-release challenge with rel1 grant expected entitlement_denied, got %v", got)
			}
			// Cross-release redemption: mutate chIOS's release_version to "v3-other" and re-sign -> reject.
			swappedRel := clone(chIOS)
			swappedRel["release_version"] = "v3-other"
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, bindKey2, swappedRel, false, "open-shorebird.install-proof.v3:"), 403); got["code"] != "challenge_invalid" {
				t.Fatalf("cross-release redemption expected challenge_invalid, got %v", got)
			}
		})

		// 3e. Reject redemption after installation binding rotated.
		t.Run("redemption_after_binding_rotated", func(t *testing.T) {
			chBeforeRotate := issueKeyChallenge(t, paidGrant)
			proofOldKey := signProof(t, bindKey2, chBeforeRotate, false, "open-shorebird.install-proof.v3:")

			// Rotate binding to bindKey3 at revision 3.
			bindKey3 := get(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
			bindPoint3 := elliptic.Marshal(elliptic.P256(), bindKey3.X, bindKey3.Y)
			bindPub3 := base64.StdEncoding.EncodeToString(bindPoint3)
			rotateBody := f.mut(obj{
				"target_id":                 f.tid,
				"subject_ref":               "edge-subject",
				"entitlement_revision":      "2",
				"public_key":                bindPub3,
				"expected_binding_revision": "2",
			})
			delete(rotateBody, "version")
			rotRec := f.call(t, "PUT", f.path+"/installation-bindings/"+f.client, f.owner, rotateBody, 200)
			if rotRec["binding_revision"] != "3" {
				t.Fatalf("expected binding_revision 3, got %v", rotRec)
			}

			// Redemption with old key fails with entitlement_denied and consumes the challenge.
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proofOldKey, 403); got["code"] != "entitlement_denied" {
				t.Fatalf("rotated binding redemption expected entitlement_denied, got %v", got)
			}
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proofOldKey, 403); got["code"] != "challenge_invalid" {
				t.Fatalf("replay after rotated denial expected challenge_invalid, got %v", got)
			}
			// Redemption with new key against old challenge fails proof verification.
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, bindKey3, chBeforeRotate, false, "open-shorebird.install-proof.v3:"), 403); got["code"] != "challenge_invalid" {
				t.Fatalf("new key on old challenge expected challenge_invalid, got %v", got)
			}

			// Verify rotation reset the paid assignment back to BASE.
			afterRotate := f.check(t, 200)
			if afterRotate["delivery"] != nil || afterRotate["grant"].(obj)["statement_sha256"] != nil {
				t.Fatalf("binding rotation did not reset paid grant to BASE: %v", afterRotate)
			}

			// Enroll bindKey3 and re-assign paid patch for the revocation subtest.
			f.install = bindKey3
			f.public = bindPub3
			f.kid = "p256-sha256:" + v3.Hash(bindPoint3)
			enCh := f.call(t, "POST", "/api/v1/patches/key-challenges", "", f.challengeBody("enroll", nil, f.kid), 200)["challenge"].(obj)
			f.call(t, "POST", "/api/v1/patches/key-redemptions", "", signProof(t, bindKey3, enCh, false, "open-shorebird.install-proof.v3:"), 200)
			f.call(t, "POST", f.path+"/selections", f.owner, f.assignBody(afterRotate["grant"].(obj), "pro", capTime), 200)
			paidGrant = f.check(t, 200)["grant"].(obj)
		})

		// 3f. Reject redemption after entitlement or installation binding revoked.
		t.Run("redemption_after_binding_or_entitlement_revoked", func(t *testing.T) {
			// Part 1: Entitlement revoked via API (reassigned to free/BASE) invalidates pending challenge.
			chBeforeFree := issueKeyChallenge(t, paidGrant)
			proofBeforeFree := signProof(t, f.install, chBeforeFree, false, "open-shorebird.install-proof.v3:")
			f.call(t, "POST", f.path+"/selections", f.owner, f.assignBody(paidGrant, "free", nil), 200)
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proofBeforeFree, 403); got["code"] != "entitlement_denied" {
				t.Fatalf("entitlement revocation redemption expected entitlement_denied, got %v", got)
			}
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proofBeforeFree, 403); got["code"] != "challenge_invalid" {
				t.Fatalf("replay after entitlement revocation expected challenge_invalid, got %v", got)
			}

			// Re-assign paid patch so we can test direct binding revocation (status != active).
			freeGrant := f.check(t, 200)["grant"].(obj)
			f.call(t, "POST", f.path+"/selections", f.owner, f.assignBody(freeGrant, "pro", capTime), 200)
			paidGrant = f.check(t, 200)["grant"].(obj)

			// Part 2: Installation binding marked revoked invalidates both in-flight redemption and new challenges.
			chBeforeBindingRevoke := issueKeyChallenge(t, paidGrant)
			proofBeforeBindingRevoke := signProof(t, f.install, chBeforeBindingRevoke, false, "open-shorebird.install-proof.v3:")
			scope := identity(f.tid, f.client)
			if err := f.db.AuthorityTransaction(ctx, rel1Row.ID, func(tx *db.AuthorityTx) error {
				var raw string
				if err := tx.Row(`SELECT document FROM v3_bindings WHERE release_id=$1 AND scope=$2`, rel1Row.ID, scope).Scan(&raw); err != nil {
					return err
				}
				b := readObj(raw)
				b["status"] = "revoked"
				return tx.Exec(`UPDATE v3_bindings SET document=$1 WHERE release_id=$2 AND scope=$3`, data(b), rel1Row.ID, scope)
			}); err != nil {
				t.Fatal(err)
			}
			if got := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proofBeforeBindingRevoke, 403); got["code"] != "entitlement_denied" {
				t.Fatalf("revoked binding redemption expected entitlement_denied, got %v", got)
			}
			if got := f.call(t, "POST", "/api/v1/patches/key-challenges", "", f.challengeBody("interpreter-key", paidGrant, "edge-interpreter-key"), 403); got["code"] != "entitlement_denied" {
				t.Fatalf("new challenge on revoked binding expected entitlement_denied, got %v", got)
			}
		})
	})
}
