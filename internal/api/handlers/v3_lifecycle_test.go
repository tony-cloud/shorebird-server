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
	"encoding/json"
	"errors"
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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shorebird-server/internal/db"
	v3 "github.com/shorebird-server/internal/selection/v3"
	"github.com/shorebird-server/internal/storage"
)

type testSigner struct {
	pub, priv []byte
	id        string
}

func newSigner(t *testing.T) testSigner {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return testSigner{pub, priv, "sha256:" + v3.Hash(pub)}
}
func (k testSigner) entry() obj {
	return obj{"key_id": k.id, "public_key": base64.StdEncoding.EncodeToString(k.pub)}
}
func (k testSigner) env(kind string, v obj) obj {
	raw := v3.Canonical(v)
	domain := "open-shorebird." + kind + "-signature.v3:"
	if kind == "release-delegations" {
		domain = "open-shorebird.release-delegations-signature.v2:"
	}
	return obj{"payload": base64.StdEncoding.EncodeToString(raw), "signatures": []any{obj{"key_id": k.id, "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.PrivateKey(k.priv), []byte(domain+v3.Hash(raw))))}}}
}
func TestV3SignerProcess(t *testing.T) {
	i := slices.Index(os.Args, "--v3-test-signer")
	if i < 0 {
		return
	}
	args := os.Args[i+1:]
	if len(args) != 7 || args[1] != "--role" || args[2] != "online-selection" || args[3] != "--key-id" || args[5] != "--message" || !strings.HasPrefix(args[6], "open-shorebird.online-selection-signature.v3:") {
		os.Exit(2)
	}
	k, e := os.ReadFile(args[0])
	if e != nil || len(k) != 64 || args[4] != "sha256:"+v3.Hash(k[32:]) {
		os.Exit(2)
	}
	fmt.Print(base64.StdEncoding.EncodeToString(ed25519.Sign(k, []byte(args[6]))))
	os.Exit(0)
}
func bytesBlob(b []byte) obj { return obj{"sha256": v3.Hash(b), "size": strconv.Itoa(len(b))} }
func clone(m obj) obj        { return readObj(data(m)) }

// Exercise handler callbacks that the real database retries after a failed attempt.
type authorityFaultStore struct {
	db.Store
	mu        sync.Mutex
	countdown int
	fault     func(context.Context, int, func(*db.AuthorityTx) error) error
}

func (s *authorityFaultStore) inject(at int, f func(context.Context, int, func(*db.AuthorityTx) error) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.countdown, s.fault = at, f
}
func (s *authorityFaultStore) AuthorityTransaction(ctx context.Context, id int, f func(*db.AuthorityTx) error) error {
	s.mu.Lock()
	var fault func(context.Context, int, func(*db.AuthorityTx) error) error
	if s.countdown > 0 {
		s.countdown--
		if s.countdown == 0 {
			fault = s.fault
			s.fault = nil
		}
	}
	s.mu.Unlock()
	if fault != nil {
		return fault(ctx, id, f)
	}
	return s.Store.AuthorityTransaction(ctx, id, f)
}

type serviceFixture struct {
	*apiFixture
	fault                                                       *authorityFaultStore
	path, appPath, base, tid, client, public, kid, runtime      string
	release, target, trust, delegation, packageBody, cas, prior obj
	root, build, artifact, online                               testSigner
	install                                                     *ecdsa.PrivateKey
	native                                                      bool
	providerStarted, providerRelease                            chan struct{}
	slow                                                        chan bool
}

func (f *serviceFixture) failCommitAfterPromotion() {
	f.fault.inject(2, func(ctx context.Context, id int, callback func(*db.AuthorityTx) error) error {
		return f.db.AuthorityTransaction(ctx, id, func(tx *db.AuthorityTx) error {
			if err := callback(tx); err != nil {
				return err
			}
			return errors.New("injected promotion commit failure")
		})
	})
}

func (f *serviceFixture) call(t *testing.T, method, path, token string, b obj, want int) obj {
	t.Helper()
	status, raw := f.request(t, method, path, token, "application/json", data(b))
	if status != want {
		var rejection struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &rejection)
		t.Fatalf("%s %s status %d (%s) want %d", method, path, status, rejection.Code, want)
	}
	if len(raw) == 0 {
		return nil
	}
	return readObj(string(raw))
}
func (f *serviceFixture) mut(extra obj) obj {
	m := clone(f.cas)
	m["version"] = 3
	m["request_id"] = uuid.NewString()
	for k, v := range extra {
		m[k] = v
	}
	return m
}
func (f *serviceFixture) upload(t *testing.T, uri string, content []byte, want int) {
	t.Helper()
	u, e := url.Parse(uri)
	if e != nil {
		t.Fatal(e)
	}
	code, _ := f.request(t, "PUT", u.RequestURI(), "", "application/octet-stream", string(content))
	if code != want {
		t.Fatalf("storage upload status %d want %d", code, want)
	}
}
func (f *serviceFixture) parallel(t *testing.T, method, path, token string, b obj, n int) ([]int, []obj) {
	t.Helper()
	codes := make([]int, n)
	out := make([]obj, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, raw := f.request(t, method, path, token, "application/json", data(b))
			codes[i] = status
			out[i] = readObj(string(raw))
		}()
	}
	wg.Wait()
	return codes, out
}

func (f *serviceFixture) compiledPackage(t *testing.T, release obj, primary, supplement []byte) (obj, []byte) {
	t.Helper()
	mode := ""
	if f.runtime == v3.IOSAOTLink {
		mode = "aot_patch_runtime_mode: ios-aot-link\n"
	}
	return f.compiledPackageWithMode(t, release, primary, supplement, mode)
}

func (f *serviceFixture) compiledPackageWithMode(t *testing.T, release obj, primary, supplement []byte, mode string) (obj, []byte) {
	t.Helper()
	platform, arch := "linux", "x86_64"
	base := []byte("base")
	extra := "deployment_trust: linux-protected-deployment\n"
	if f.runtime == v3.IOSAOTLink {
		platform, arch = "ios", "aarch64"
		extra = "deployment_trust: ios-signed-distribution\n" + mode + "native_patch_max_bytes: 1048576\n"
		base = iosLinkContent(t, "base.bin")
	} else if f.native {
		root := get(os.ReadFile("../../../testdata/first-party-tls/certificates/update-ca.der"))
		extra += "security_development_exceptions: false\nupdate_service_ca_der: " + base64.StdEncoding.EncodeToString(root) + "\n"
	} else {
		platform, arch = "ios", "aarch64"
		extra = "deployment_trust: ios-signed-distribution\naot_patch_runtime_mode: dart-bytecode-interpreter\naot_patch_base_snapshot_hash: " + v3.Hash([]byte("base")) + "\n"
	}
	prefix := []byte(fmt.Sprintf("app_id: %s\naot_patch_app_build_id: %s\nbase_url: %s\nsecurity_profile: hardened\nsecurity_contract_version: 2\ntoolchain_id: %s\nselection_protocol: 3\npatch_verification: strict\npatch_response_verification: required\n", f.app.ID, release["release_version"], f.base, release["toolchain_id"]) + extra)
	buildDelegations := get(base64.StdEncoding.DecodeString(val(f.trust["delegations"].(obj), "payload")))
	manifest := obj{"schema": "open-shorebird.build-manifest", "contract_version": 2, "security_profile": "hardened", "toolchain_id": release["toolchain_id"], "development_exceptions": false, "signer_key_id": f.build.id, "delegations_sha256": v3.Hash(buildDelegations), "config_sha256": v3.Hash(prefix), "modules": []any{obj{"platform": platform, "arch": arch, "measurement": "sha256:" + v3.Hash([]byte("module"))}}, "package_identity": obj{"android_signing_cert_sha256": []any{}, "apple_team_ids": []any{}}}
	mr := v3.Canonical(manifest)
	sig := ed25519.Sign(f.build.priv, []byte("open-shorebird.build-manifest-signature.v2:"+v3.Hash(mr)))
	b64 := base64.RawURLEncoding.EncodeToString
	yaml := append(prefix, []byte("shorebird_build_manifest: v2."+b64(mr)+"."+b64(sig)+"."+b64(v3.Canonical(f.trust))+"\n")...)
	target := obj{"platform": platform, "arch": arch, "runtime_profile": f.runtime, "base_artifact_hash": v3.Hash(base), "host_abi_hash": nil, "manifest_sha256": v3.Hash(mr), "primary": bytesBlob(primary), "supplement": nil}
	if supplement != nil {
		target["supplement"] = bytesBlob(supplement)
	}
	return target, yaml
}

func (f *serviceFixture) uploadReleaseArtifact(t *testing.T, path, platform, arch string, content []byte) obj {
	t.Helper()
	status, raw := f.multipart(t, path+"/artifacts", f.owner, map[string]string{"arch": arch, "platform": platform, "hash": v3.Hash(content), "size": strconv.Itoa(len(content)), "filename": "package.zip"})
	if status != 201 {
		t.Fatalf("release artifact status %d", status)
	}
	pkg := readObj(string(raw))
	f.upload(t, val(pkg, "url"), content, 200)
	return pkg
}

func newServiceFixture(t *testing.T, api *apiFixture, native bool) *serviceFixture {
	t.Helper()
	runtime := "interpreter-body"
	if native {
		runtime = "native-aot"
	}
	return newServiceFixtureForRuntime(t, api, runtime)
}

func newServiceFixtureForRuntime(t *testing.T, api *apiFixture, runtime string) *serviceFixture {
	t.Helper()
	f := &serviceFixture{apiFixture: api, runtime: runtime, root: newSigner(t), online: newSigner(t), artifact: newSigner(t), client: v3.Hash([]byte("persistent-test-install")), native: runtime != "interpreter-body", slow: make(chan bool, 1), providerStarted: make(chan struct{}), providerRelease: make(chan struct{})}
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer isolated-provider" || r.TLS == nil {
			w.WriteHeader(403)
			return
		}
		var req obj
		raw, _ := io.ReadAll(r.Body)
		req = readObj(string(raw))
		if req["target_id"] != f.tid || req["requested_key_id"] != "test-interpreter-key" {
			w.WriteHeader(403)
			return
		}
		select {
		case <-f.slow:
			close(f.providerStarted)
			<-f.providerRelease
		default:
		}
		w.Write(bytes.Repeat([]byte{87}, 32))
	}))
	t.Cleanup(provider.Close)
	server := httptest.NewUnstartedServer(nil)
	f.base = "https://" + server.Listener.Addr().String()
	objects, e := storage.NewLocalStore(t.TempDir(), f.base, "private-test-storage")
	if e != nil {
		t.Fatal(e)
	}
	f.objects = objects
	f.build = newSigner(t)
	now := time.Now().UTC()
	start := now.Add(-time.Hour).Format("2006-01-02T15:04:05Z")
	end := now.Add(time.Hour).Format("2006-01-02T15:04:05Z")
	pin := obj{"schema": "open-shorebird.release-root", "contract_version": 2, "version": 1, "threshold": 1, "keys": []any{f.root.entry()}, "expires_at": end}
	bk := f.build.entry()
	bk["not_before"] = start
	bk["not_after"] = end
	delegates := obj{"schema": "open-shorebird.release-delegations", "contract_version": 2, "version": 1, "root_version": 1, "issued_at": start, "expires_at": end, "roles": obj{"build-manifest": []any{bk}, "artifact-catalog": []any{}}, "revoked_key_ids": []any{}}
	f.trust = obj{"schema": "open-shorebird.release-trust", "contract_version": 2, "root_chain": []any{}, "delegations": f.root.env("release-delegations", delegates)}
	f.release = obj{"app_id": f.app.ID.String(), "release_version": "v3", "toolchain_id": "sha256:" + v3.Hash([]byte("toolchain")), "security_profile": "hardened", "diversification_profile_id": nil}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	keyFile := filepath.Join(t.TempDir(), "online.key")
	if e = os.WriteFile(keyFile, f.online.priv, 0600); e != nil {
		t.Fatal(e)
	}
	cfg := &V3Config{Audience: f.base, Apps: map[string]V3AppConfig{f.app.ID.String(): {Root: base64.StdEncoding.EncodeToString(v3.Canonical(pin)), Minimum: 1, Releases: map[string]V3ReleaseConfig{"v3": {OnlineKeyID: f.online.id, Signer: []string{exe, "-test.run=^TestV3SignerProcess$", "--", "--v3-test-signer", keyFile}, NativeMaster: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{41}, 32)), InterpreterProviderURL: provider.URL, InterpreterProviderToken: "isolated-provider", providerTransport: provider.Client().Transport}}}}}
	f.fault = &authorityFaultStore{Store: f.db}
	server.Config.Handler = NewRouterWithOptions(f.auth, f.fault, objects, nil, f.base, PatchDeliveryConfig{}, RouterOptions{V3: cfg})
	server.StartTLS()
	t.Cleanup(server.Close)
	f.server = server
	f.appPath = "/api/v1/apps/" + f.app.ID.String()
	created := f.call(t, "POST", f.appPath+"/releases", f.owner, obj{"version": "v3", "flutter_revision": "test", "selection_protocol": 3}, 201)
	rid := fmt.Sprint(created["release"].(obj)["id"])
	f.path = f.appPath + "/releases/" + rid
	primary := []byte("opaque host archive independently approved by operator")
	supplement := []byte("approved supplement archive")
	var yaml []byte
	f.target, yaml = f.compiledPackage(t, f.release, primary, supplement)
	platform, arch := val(f.target, "platform"), val(f.target, "arch")
	f.tid = v3.TargetID(f.release, f.target)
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
	f.delegation = obj{"schema": "open-shorebird.update-delegation", "version": 3, "release": f.release, "generation": "1", "root_version": "1", "root_sha256": v3.Hash(v3.Canonical(pin)), "build_delegations_version": "1", "build_delegations_sha256": v3.Hash(v3.Canonical(delegates)), "issued_at": dec(now.Unix() - 120), "expires_at": dec(now.Unix() + 3600), "targets": []any{f.target}, "roles": roles, "role_history": history, "revoked_key_ids": []any{}}
	primaryArch, supplementArch := arch, "supplement"
	if runtime == v3.IOSAOTLink {
		primaryArch, supplementArch = "xcarchive", "ios_supplement"
	}
	pkg := f.uploadReleaseArtifact(t, f.path, platform, primaryArch, primary)
	listCount := func(token string, want int) {
		t.Helper()
		list := f.call(t, "GET", f.path+"/artifacts", token, nil, 200)["artifacts"].([]any)
		if len(list) != want {
			t.Fatalf("package count %d want %d", len(list), want)
		}
	}
	addStaging := func(platform, arch string) {
		t.Helper()
		status, _ := f.multipart(t, f.path+"/artifacts", f.owner, map[string]string{"arch": arch, "platform": platform, "hash": v3.Hash([]byte("draft")), "size": "5", "filename": "draft.zip"})
		if status != 201 {
			t.Fatalf("staged platform %s status %d", platform, status)
		}
	}
	sup := f.uploadReleaseArtifact(t, f.path, platform, supplementArch, supplement)
	addStaging(platform, "unassociated")
	listCount(f.owner, 3)
	listCount(f.reader, 0)
	f.call(t, "GET", f.path+"/artifacts", f.outsider, nil, 403)
	f.packageBody = obj{"expected_generation": "0", "expected_delegation_sha256": nil, "trust": f.trust, "delegation": f.root.env("update-delegation", f.delegation), "packages": []any{obj{"target_id": f.tid, "release_artifact_id": fmt.Sprint(pkg["id"]), "supplement_artifact_id": fmt.Sprint(sup["id"]), "compiled_yaml": base64.StdEncoding.EncodeToString(yaml)}}}
	f.call(t, "PUT", f.path+"/update-authority", f.outsider, f.packageBody, 403)
	if runtime == v3.IOSAOTLink {
		f.rejectInvalidIOSPackages(t, primary, supplement)
	}
	f.failCommitAfterPromotion()
	f.call(t, "PUT", f.path+"/update-authority", f.owner, f.packageBody, 503)
	f.upload(t, val(pkg, "url"), bytes.Repeat([]byte{'?'}, len(primary)), 200)
	f.upload(t, val(sup, "url"), bytes.Repeat([]byte{'?'}, len(supplement)), 200)
	codes, _ := f.parallel(t, "PUT", f.path+"/update-authority", f.owner, f.packageBody, 2)
	if !slices.Equal(codes, []int{200, 200}) {
		t.Fatalf("concurrent authority %v", codes)
	}
	f.upload(t, val(pkg, "url"), bytes.Repeat([]byte{'?'}, len(primary)), 200)
	f.cas = obj{"expected_generation": "1", "expected_delegation_sha256": v3.Hash(v3.Canonical(f.delegation))}
	f.call(t, "PATCH", f.path, f.owner, f.mut(obj{"platform": platform, "arches": []any{arch}, "status": "active"}), 200)
	listCount(f.reader, 2)
	listCount(f.owner, 2)
	addStaging("android", "arm")
	listCount(f.owner, 3)
	listCount(f.reader, 2)
	f.prior = obj{"generation": "0", "delegation_sha256": nil, "epoch": "0", "grant_sha256": nil}
	return f
}
func (f *serviceFixture) check(t *testing.T, want int) obj {
	q := clone(f.release)
	for _, k := range []string{"platform", "arch", "runtime_profile", "base_artifact_hash", "host_abi_hash", "manifest_sha256"} {
		q[k] = f.target[k]
	}
	q["client_id_hash"] = f.client
	q["channel"] = "stable"
	q["nonce"] = uuid.NewString()
	q["prior"] = f.prior
	r := f.call(t, "POST", "/api/v1/patches/check", "", obj{"selection_protocol": 3, "request": q}, want)
	if want == 200 {
		env := r["selection"].(obj)
		s := readObj(string(get(base64.StdEncoding.DecodeString(val(env, "payload")))))
		if !same(s["request"], q) {
			t.Fatal("selection nonce or prior")
		}
		return s
	}
	return r
}
func (f *serviceFixture) proof(t *testing.T, c obj) obj {
	t.Helper()
	sum := sha256.Sum256(append([]byte("open-shorebird.install-proof.v3:"), v3.Canonical(c)...))
	r, s, e := ecdsa.Sign(rand.Reader, f.install, sum[:])
	if e != nil {
		t.Fatal(e)
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(f.install.Params().N), 1)) > 0 {
		s.Sub(f.install.Params().N, s)
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return obj{"version": 3, "proof": base64.StdEncoding.EncodeToString(sig[:]), "challenge": c}
}
func (f *serviceFixture) challengeBody(action string, g obj, key string) obj {
	epoch := "0"
	var hash any
	if g != nil {
		epoch = val(g["descriptor"].(obj), "epoch")
		hash = v3.GrantDigest(g)
	}
	return obj{"version": 3, "action": action, "app_id": f.app.ID.String(), "release_version": "v3", "target_id": f.tid, "client_id_hash": f.client, "installation_key_id": f.kid, "generation": f.cas["expected_generation"], "epoch": epoch, "grant_sha256": hash, "requested_key_id": key}
}
func (f *serviceFixture) enroll(t *testing.T) {
	f.install = get(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	point := elliptic.Marshal(elliptic.P256(), f.install.X, f.install.Y)
	f.public = base64.StdEncoding.EncodeToString(point)
	f.kid = "p256-sha256:" + v3.Hash(point)
	b := f.mut(obj{"target_id": f.tid, "subject_ref": "owner-subject", "entitlement_revision": "1", "public_key": f.public, "expected_binding_revision": "0"})
	delete(b, "version")
	req := f.challengeBody("enroll", nil, f.kid)
	f.call(t, "POST", "/api/v1/patches/key-challenges", "", req, 403)
	f.call(t, "PUT", f.path+"/installation-bindings/"+f.client, f.reader, b, 403)
	f.call(t, "PUT", f.path+"/installation-bindings/"+f.client, f.owner, b, 200)
	c := f.call(t, "POST", "/api/v1/patches/key-challenges", "", req, 200)["challenge"].(obj)
	proof := f.proof(t, c)
	replacement := clone(b)
	replacement["expected_binding_revision"] = "1"
	replacement["request_id"] = uuid.NewString()
	next := get(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	newPoint := elliptic.Marshal(elliptic.P256(), next.X, next.Y)
	replacement["public_key"] = base64.StdEncoding.EncodeToString(newPoint)
	takeover := clone(replacement)
	takeover["subject_ref"] = "another-account"
	f.call(t, "PUT", f.path+"/installation-bindings/"+f.client, f.owner, takeover, 403)
	receipt := f.call(t, "PUT", f.path+"/installation-bindings/"+f.client, f.owner, replacement, 200)
	if receipt["binding_revision"] != "2" {
		t.Fatal("replacement revision")
	}
	old := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proof, 403)
	if old["code"] != "entitlement_denied" {
		t.Fatal("stale proved challenge not consumed with entitlement denial")
	}
	if f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proof, 403)["code"] != "challenge_invalid" {
		t.Fatal("replayed proved challenge")
	}
	f.install = next
	f.public = val(replacement, "public_key")
	f.kid = "p256-sha256:" + v3.Hash(newPoint)
	req = f.challengeBody("enroll", nil, f.kid)
	c = f.call(t, "POST", "/api/v1/patches/key-challenges", "", req, 200)["challenge"].(obj)
	if c["binding_revision"] != receipt["binding_revision"] {
		t.Fatal("challenge differs from authenticated receipt")
	}
	proof = f.proof(t, c)
	invalid := clone(proof)
	invalid["proof"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	f.call(t, "POST", "/api/v1/patches/key-redemptions", "", invalid, 403)
	codes, _ := f.parallel(t, "POST", "/api/v1/patches/key-redemptions", "", proof, 2)
	sort.Ints(codes)
	if !slices.Equal(codes, []int{200, 403}) {
		t.Fatalf("single-use enrollment %v", codes)
	}
	// Recover a lost success response by proving the same current key again.
	fresh := f.call(t, "POST", "/api/v1/patches/key-challenges", "", req, 200)["challenge"].(obj)
	if fresh["binding_revision"] != receipt["binding_revision"] || fresh["nonce"] == c["nonce"] {
		t.Fatal("enrollment recovery challenge")
	}
	f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proof, 403)
	if confirmed := f.call(t, "POST", "/api/v1/patches/key-redemptions", "", f.proof(t, fresh), 200); confirmed["binding_revision"] != receipt["binding_revision"] || confirmed["installation_key_id"] != receipt["installation_key_id"] {
		t.Fatal("recovery changed the binding")
	}
	if saved := f.call(t, "PUT", f.path+"/installation-bindings/"+f.client, f.owner, replacement, 200); !same(saved, receipt) {
		t.Fatal("replacement retry changed committed receipt")
	}

}

type testPatch struct {
	pid, num, digest string
	target           obj
	transport        []byte
	mapBody          obj
	cap              any
}

func (f *serviceFixture) rejectMalformedInterpreter(t *testing.T, p obj, artifact []byte) {
	t.Helper()
	invalid := readObj(string(artifact))
	delete(invalid, "payload_kind")
	raw := v3.Canonical(invalid)
	transport := interpreterTestTransport(t, raw)
	res := f.call(t, "POST", f.path+"/patches", f.owner, f.mut(obj{}), 200)
	s := clone(p)
	s["artifact"], s["transport"], s["patch_number"] = bytesBlob(raw), bytesBlob(transport), res["patch_number"]
	id := val(res, "patch_id")
	path := f.appPath + "/patches/" + id + "/artifacts"
	rec := f.call(t, "POST", path, f.owner, f.mut(obj{"statement": f.artifact.env("patch-artifact", s)}), 200)
	f.upload(t, val(rec, "upload_url"), transport, 200)
	f.call(t, "POST", path+"/"+val(rec, "artifact_id")+"/finalize", f.owner, f.mut(obj{}), 409)
	f.call(t, "POST", f.path+"/patches/"+id+"/promote", f.owner, f.mut(obj{"action": "promote"}), 409)
}

func (f *serviceFixture) patch(t *testing.T, index, revision string) testPatch {
	t.Helper()
	reserve := f.mut(obj{})
	codes, receipts := f.parallel(t, "POST", f.path+"/patches", f.owner, reserve, 2)
	if !slices.Equal(codes, []int{200, 200}) || !same(receipts[0], receipts[1]) {
		t.Fatal("reservation race", codes)
	}
	pid, n := val(receipts[0], "patch_id"), val(receipts[0], "patch_number")
	p := clone(f.target)
	for _, k := range []string{"primary", "supplement", "manifest_sha256"} {
		delete(p, k)
	}
	for k, v := range (obj{"schema": "open-shorebird.patch-artifact", "version": 3, "release": f.release, "target_id": f.tid, "patch_number": n, "variant_id": "pro", "license_type": "paid", "issued_at": dec(time.Now().Unix()), "signer_key_id": f.artifact.id}) {
		p[k] = v
	}
	var artifact, transport []byte
	var cap any
	if f.native {
		if f.runtime == v3.IOSAOTLink {
			artifact = iosLinkContent(t, "artifact.bin")
			transport = iosLinkContent(t, "transport.zst")
			if index == "B" {
				// Publish a distinct transport for the same linked image.
				transport = interpreterTestTransport(t, artifact)
			}
			p["format"] = "ios-aot-link-vmcode-v1"
		} else {
			artifact = []byte("reconstructed test image " + index)
			transport = []byte("test publisher transport " + index)
			p["format"] = "native-aot-image-v1"
		}
		p["encryption"] = "transport-aes-256-gcm"
		p["artifact_key_id"] = nil
	} else {
		stamp := time.Now().UTC().Add(20 * time.Minute)
		cap = dec(stamp.Unix())
		plain := []byte("test interpreter content " + index)
		m := obj{"patch_snapshot_hash": v3.Hash(plain), "sdk_hash": v3.Hash([]byte("sdk")), "app_id": f.app.ID.String(), "app_build_id": "v3", "base_snapshot_hash": f.target["base_artifact_hash"], "target_os": "ios", "target_arch": "arm64", "runtime_mode": "dart-bytecode-interpreter", "flavor_id": "pro", "license_type": "paid", "offline_expires_at": stamp.Format("2006-01-02T15:04:05") + ".987Z"}
		aad := v3.Canonical(m)
		block := get(aes.NewCipher(bytes.Repeat([]byte{87}, 32)))
		gcm := get(cipher.NewGCM(block))
		nonce := randomBytes(12)
		ciphertext := gcm.Seal(nil, nonce, plain, aad)
		enc := base64.StdEncoding.EncodeToString
		artifact = v3.Canonical(obj{"payload_kind": "full-snapshot", "reconstructed_size": len(plain), "format": "open-aot-vmcode-encrypted-v1", "metadata": m, "encryption": obj{"algorithm": "AES-256-GCM", "key_id": "test-interpreter-key", "nonce_base64": enc(nonce), "tag_base64": enc(ciphertext[len(ciphertext)-16:]), "aad_sha256": v3.Hash(aad)}, "payload_sha256": v3.Hash(plain), "encrypted_payload_base64": enc(ciphertext[:len(ciphertext)-16])})
		transport = interpreterTestTransport(t, artifact)
		p["format"] = "open-aot-vmcode-encrypted-v1"
		p["encryption"] = "artifact-aes-256-gcm"
		p["artifact_key_id"] = "test-interpreter-key"
	}
	p["artifact"] = bytesBlob(artifact)
	p["transport"] = bytesBlob(transport)
	p["offline_expires_at"] = cap
	if !f.native && index == "A" {
		f.rejectMalformedInterpreter(t, p, artifact)
	}
	createPath := f.appPath + "/patches/" + pid + "/artifacts"
	if f.runtime == v3.IOSAOTLink && index == "A" {
		f.rejectInvalidIOSStatements(t, createPath, p)
	}
	create := f.mut(obj{"statement": f.artifact.env("patch-artifact", p)})
	codes, receipts = f.parallel(t, "POST", createPath, f.owner, create, 2)
	if !slices.Equal(codes, []int{200, 200}) || receipts[0]["artifact_id"] != receipts[1]["artifact_id"] {
		t.Fatal("registration race", codes)
	}
	registered := receipts[0]
	uri := val(registered, "upload_url")
	alt := clone(p)
	alt["variant_id"] = "other"
	f.call(t, "POST", createPath, f.owner, f.mut(obj{"statement": f.artifact.env("patch-artifact", alt)}), 409)
	path := f.path + "/patches/" + pid
	f.call(t, "POST", path+"/promote", f.owner, f.mut(obj{"action": "promote"}), 409)
	f.upload(t, uri, bytes.Repeat([]byte{'?'}, len(transport)), 200)
	final := createPath + "/" + val(registered, "artifact_id") + "/finalize"
	body := f.mut(obj{})
	f.call(t, "POST", final, f.owner, body, 409)
	f.upload(t, uri, transport, 200)
	f.failCommitAfterPromotion()
	f.call(t, "POST", final, f.owner, body, 503)
	f.upload(t, uri, bytes.Repeat([]byte{'?'}, len(transport)), 200)
	codes, _ = f.parallel(t, "POST", final, f.owner, body, 2)
	if !slices.Equal(codes, []int{200, 200}) {
		t.Fatal("finalize race", codes)
	}
	f.upload(t, uri, bytes.Repeat([]byte{'?'}, len(transport)), 200)
	f.call(t, "POST", path+"/promote", f.owner, f.mut(obj{"action": "promote"}), 200)
	target := obj{"kind": "patch", "patch_number": n, "encryption": p["encryption"], "artifact_key_id": p["artifact_key_id"], "artifact_hash": v3.Hash(artifact)}
	mapping := f.mut(obj{"platform": f.target["platform"], "arch": f.target["arch"], "channel": "stable", "license_type": "paid", "expected_mapping_revision": revision, "target": target})
	f.call(t, "PUT", f.path+"/variants/pro", f.owner, mapping, 200)
	return testPatch{pid, n, val(registered, "statement_sha256"), target, transport, mapping, cap}
}
func (f *serviceFixture) assignBody(prior obj, variant string, cap any) obj {
	d := prior["descriptor"].(obj)
	return f.mut(obj{"target_id": f.tid, "client_id_hash": f.client, "channel": "stable", "variant_id": variant, "entitlement_revision": uuid.NewString(), "not_before": dec(time.Now().Unix() - 1), "offline_valid_until": cap, "expected_epoch": d["epoch"], "expected_grant_sha256": v3.GrantDigest(prior)})
}
func (f *serviceFixture) rotate(t *testing.T) {
	next := clone(f.delegation)
	next["generation"] = revNext(f.delegation["generation"])
	b := clone(f.cas)
	b["trust"] = f.trust
	b["packages"] = []any{}
	b["delegation"] = f.root.env("update-delegation", next)
	f.call(t, "PUT", f.path+"/update-authority", f.owner, b, 200)
	f.delegation = next
	f.cas = obj{"expected_generation": next["generation"], "expected_delegation_sha256": v3.Hash(v3.Canonical(next))}
}

func (f *serviceFixture) artifactUploadRetry(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	rid := get(f.db.GetReleaseByAppIDAndVersion(ctx, f.app.ID, "v3")).ID
	transport := []byte("publisher transport after interrupted upload")
	artifact := []byte("test reconstructed image")
	register := func() (obj, string, obj, obj) {
		patch := f.call(t, "POST", f.path+"/patches", f.owner, f.mut(obj{}), 200)
		path := f.appPath + "/patches/" + val(patch, "patch_id") + "/artifacts"
		statement := clone(f.target)
		for _, field := range []string{"primary", "supplement", "manifest_sha256"} {
			delete(statement, field)
		}
		for field, value := range (obj{
			"schema": "open-shorebird.patch-artifact", "version": 3, "release": f.release,
			"target_id": f.tid, "patch_number": patch["patch_number"], "variant_id": "pro", "license_type": "paid",
			"issued_at": dec(time.Now().Unix()), "signer_key_id": f.artifact.id,
			"format": "native-aot-image-v1", "encryption": "transport-aes-256-gcm", "artifact_key_id": nil,
			"artifact": bytesBlob(artifact), "transport": bytesBlob(transport), "offline_expires_at": nil,
		}) {
			statement[field] = value
		}
		create := f.mut(obj{"statement": f.artifact.env("patch-artifact", statement)})
		return patch, path, create, f.call(t, "POST", path, f.owner, create, 200)
	}
	deadline := time.Now().Add(-time.Minute).Unix()
	const receiptQuery = `SELECT receipt FROM v3_receipts WHERE release_id=$1 AND route=$2 AND request_id=$3`
	expire := func(path string, create obj) obj {
		var expired obj
		err := f.db.AuthorityTransaction(ctx, rid, func(tx *db.AuthorityTx) error {
			var raw string
			if err := tx.Row(receiptQuery, rid, "POST "+path, create["request_id"]).Scan(&raw); err != nil {
				return err
			}
			expired = readObj(raw)
			expired["upload_expires"] = dec(deadline)
			return tx.Exec(`UPDATE v3_receipts SET receipt=$4 WHERE release_id=$1 AND route=$2 AND request_id=$3`, rid, "POST "+path, create["request_id"], data(expired))
		})
		if err != nil {
			t.Fatal(err)
		}
		return expired
	}
	base := f.check(t, 200)["grant"]
	patch, path, create, original := register()
	if replay := f.call(t, "POST", path, f.owner, create, 200); !same(replay, original) {
		t.Fatal("unexpired replay changed the receipt")
	}
	f.upload(t, val(original, "upload_url"), transport[:len(transport)/2], 400)
	patchPath := f.path + "/patches/" + val(patch, "patch_id")
	f.call(t, "POST", patchPath+"/rollback", f.owner, f.mut(obj{"action": "rollback"}), 200)
	rollforward := f.mut(obj{"action": "rollforward"})
	if rejection := f.call(t, "POST", patchPath+"/rollforward", f.owner, rollforward, 409); rejection["code"] != "artifact_pending" {
		t.Fatal("rollforward accepted an incomplete artifact")
	}
	expired := expire(path, create)
	stage := val(expired, "staging_key")
	storedGrant := f.objects.(storage.StagingGrant)
	oldURL := get(storedGrant.StagingURL(stage, deadline, int64(len(transport))))
	f.upload(t, oldURL, transport, 403)
	f.call(t, "POST", path, f.reader, create, 403)
	conflict := clone(create)
	conflict["expected_generation"] = "2"
	if rejection := f.call(t, "POST", path, f.owner, conflict, 409); rejection["code"] != "selection_conflict" {
		t.Fatal("changed body reused the request ID")
	}
	setStage := func(key string) {
		t.Helper()
		if err := f.db.AuthorityTransaction(ctx, rid, func(tx *db.AuthorityTx) error {
			return tx.Exec(`UPDATE patch_artifacts SET storage_key=$1 WHERE id=$2`, key, num(original["artifact_id"]))
		}); err != nil {
			t.Fatal(err)
		}
	}
	setStage("staging-v3/patches/" + uuid.NewString())
	if rejection := f.call(t, "POST", path, f.owner, create, 409); rejection["code"] != "artifact_unapproved" {
		t.Fatal("replay accepted replaced staging state")
	}
	setStage(stage)
	renewed := f.call(t, "POST", path, f.owner, create, 200)
	newURL := val(renewed, "upload_url")
	oldGrant, newGrant := get(url.Parse(oldURL)), get(url.Parse(newURL))
	newDeadline := num(newGrant.Query().Get("expires"))
	now := time.Now()
	if newGrant.Path != oldGrant.Path || newGrant.Query().Get("size") != oldGrant.Query().Get("size") || newDeadline <= now.Unix() || newDeadline > now.Add(30*time.Minute).Unix() {
		t.Fatal("renewed grant changed the staging identity, size, or lifetime bound")
	}
	renewed["upload_url"] = original["upload_url"]
	if !same(renewed, original) {
		t.Fatal("renewal changed the registration receipt fields")
	}
	var raw string
	var receipts, statements, artifacts int
	if err := f.db.AuthorityTransaction(ctx, rid, func(tx *db.AuthorityTx) error {
		if err := tx.Row(receiptQuery, rid, "POST "+path, create["request_id"]).Scan(&raw); err != nil {
			return err
		}
		return tx.Row(`SELECT (SELECT COUNT(*) FROM v3_receipts WHERE release_id=$1 AND route=$2), (SELECT COUNT(*) FROM v3_statements WHERE release_id=$1), (SELECT COUNT(*) FROM patch_artifacts JOIN patches ON patches.id=patch_id WHERE release_id=$1)`, rid, "POST "+path).Scan(&receipts, &statements, &artifacts)
	}); err != nil {
		t.Fatal(err)
	}
	if raw != data(expired) || receipts != 1 || statements != 1 || artifacts != 1 {
		t.Fatal("renewal mutated the persisted registration or receipt")
	}
	f.upload(t, newURL, transport, 200)
	f.call(t, "POST", path+"/"+val(original, "artifact_id")+"/finalize", f.owner, f.mut(obj{}), 200)
	target := obj{"kind": "patch", "patch_number": patch["patch_number"], "encryption": "transport-aes-256-gcm", "artifact_key_id": nil, "artifact_hash": v3.Hash(artifact)}
	mapping := f.mut(obj{"platform": f.target["platform"], "arch": f.target["arch"], "channel": "stable", "license_type": "paid", "expected_mapping_revision": "0", "target": target})
	if rejection := f.call(t, "PUT", f.path+"/variants/pro", f.owner, mapping, 409); rejection["code"] != "artifact_unapproved" {
		t.Fatal("finalization made the rolled-back artifact eligible for mapping")
	}
	if rejection := f.call(t, "POST", path, f.owner, create, 409); rejection["code"] != "artifact_unapproved" {
		t.Fatal("finalized artifact received a renewed upload grant")
	}
	f.call(t, "POST", path, f.owner, f.mut(obj{"statement": create["statement"]}), 409)
	f.call(t, "POST", patchPath+"/rollforward", f.owner, rollforward, 200)
	f.call(t, "PUT", f.path+"/variants/pro", f.owner, mapping, 200)
	selection := f.check(t, 200)
	if selection["delivery"] != nil || !same(selection["grant"], base) {
		t.Fatal("upload recovery, rollforward, or mapping changed the existing BASE grant")
	}

	_, path, create, _ = register()
	expire(path, create)
	f.rotate(t)
	if rejection := f.call(t, "POST", path, f.owner, create, 409); rejection["code"] != "authority_conflict" {
		t.Fatal("pending artifact received a renewed grant under stale authority")
	}
}

func (f *serviceFixture) lifecycle(t *testing.T) {
	t.Helper()
	orig := f.check(t, 200)["grant"].(obj)
	if orig["statement_sha256"] != nil || orig["descriptor"].(obj)["offline_valid_until"] != nil {
		t.Fatal("initial perpetual BASE")
	}
	f.call(t, "PATCH", f.path, f.owner, obj{"platform": f.target["platform"], "status": "active", "metadata": obj{"security_record": obj{}}}, 400)
	f.enroll(t)
	a := f.patch(t, "A", "0")
	assign := f.assignBody(orig, "pro", a.cap)
	rec := f.call(t, "POST", f.path+"/selections", f.owner, assign, 200)
	initial := rec["grant"].(obj)
	sel := f.check(t, 200)
	grant := sel["grant"].(obj)
	if !same(initial, grant) || grant["statement_sha256"] != a.digest {
		t.Fatal("server assignment")
	}
	action := "native-key"
	keyID := ""
	del := sel["delivery"].(obj)
	if f.native {
		keyID = val(del["encryption"].(obj), "key_id")
	} else {
		action = "interpreter-key"
		keyID = "test-interpreter-key"
	}
	if f.runtime == v3.IOSAOTLink {
		f.call(t, "POST", "/api/v1/patches/key-challenges", "", f.challengeBody("interpreter-key", grant, "test-interpreter-key"), 403)
		for k, v := range (obj{"base_artifact_hash": v3.Hash([]byte("other base")), "runtime_profile": "native-aot", "manifest_sha256": v3.Hash([]byte("other manifest"))}) {
			wrong := clone(sel["request"].(obj))
			wrong[k] = v
			f.call(t, "POST", "/api/v1/patches/check", "", obj{"selection_protocol": 3, "request": wrong}, 409)
		}
	}
	fabricated := clone(grant)
	fabricated["descriptor"].(obj)["entitlement_revision"] = "fabricated-with-online-key"
	signedFabrication := f.online.env("online-selection", obj{"schema": "open-shorebird.online-selection", "version": 3, "signer_key_id": f.online.id, "request": sel["request"], "issued_at": sel["issued_at"], "grant": fabricated, "grant_sha256": v3.GrantDigest(fabricated), "delivery": del})
	if signedFabrication["payload"] == nil {
		t.Fatal("missing test signature")
	}
	f.call(t, "POST", "/api/v1/patches/key-challenges", "", f.challengeBody(action, fabricated, keyID), 403)
	challenge := func(g obj, key string) obj {
		b := f.challengeBody(action, g, key)
		resp := f.call(t, "POST", "/api/v1/patches/key-challenges", "", b, 200)
		return f.proof(t, resp["challenge"].(obj))
	}
	proof := challenge(grant, keyID)
	codes, results := f.parallel(t, "POST", "/api/v1/patches/key-redemptions", "", proof, 2)
	idx := slices.Index(codes, 200)
	if idx < 0 || codes[1-idx] != 403 {
		t.Fatalf("single-use key %v", codes)
	}
	key := get(base64.StdEncoding.DecodeString(val(results[idx], "key")))
	u := get(url.Parse(val(del, "download_url")))
	status, wire := f.request(t, "GET", u.RequestURI(), "", "", "")
	if status != 200 {
		t.Fatal("download", status)
	}
	if f.native {
		en := del["encryption"].(obj)
		aad := get(base64.RawURLEncoding.DecodeString(val(en, "aad")))
		nonce := get(base64.RawURLEncoding.DecodeString(val(en, "nonce")))
		gcm := get(cipher.NewGCM(get(aes.NewCipher(key))))
		wire = get(gcm.Open(nil, nonce, wire, aad))
	} else if !bytes.Equal(key, bytes.Repeat([]byte{87}, 32)) {
		t.Fatal("interpreter resolver bytes")
	}
	if !bytes.Equal(wire, a.transport) {
		t.Fatal("changed staged bytes affected delivery")
	}
	clear(key)
	b := f.patch(t, "B", "1")
	if b.num == a.num {
		t.Fatal("reused patch number")
	}
	f.rotate(t)
	current := f.check(t, 200)
	newGrant := current["grant"].(obj)
	if newGrant["statement_sha256"] != a.digest || newGrant["descriptor"].(obj)["epoch"] != "1" || newGrant["descriptor"].(obj)["offline_valid_until"] != initial["descriptor"].(obj)["offline_valid_until"] {
		t.Fatal("rotation remapped stored assignment or renewed lease")
	}
	historical := f.call(t, "POST", f.path+"/selections", f.owner, assign, 200)
	if historical["generation"] != "1" || !same(rec, historical) {
		t.Fatal("historical receipt reapplied")
	}
	conflicting := clone(assign)
	conflicting["entitlement_revision"] = "changed-on-replay"
	f.call(t, "POST", f.path+"/selections", f.owner, conflicting, 409)
	stale := clone(assign)
	stale["request_id"] = uuid.NewString()
	f.call(t, "POST", f.path+"/selections", f.owner, stale, 409)
	if f.native {
		keyID = val(current["delivery"].(obj)["encryption"].(obj), "key_id")
	}
	staleProof := challenge(newGrant, keyID)
	if !f.native {
		f.slow <- true
		done := make(chan int, 1)
		go func() {
			s, _ := f.request(t, "POST", "/api/v1/patches/key-redemptions", "", "application/json", data(staleProof))
			done <- s
		}()
		select {
		case <-f.providerStarted:
		case <-time.After(10 * time.Second):
			t.Fatal("provider did not start")
		}
		f.call(t, "POST", f.path+"/patches/"+a.pid+"/rollback", f.owner, f.mut(obj{"action": "rollback"}), 200)
		close(f.providerRelease)
		if s := <-done; s != 403 {
			t.Fatal("provider race released key", s)
		}
	} else {
		f.call(t, "POST", f.path+"/patches/"+a.pid+"/rollback", f.owner, f.mut(obj{"action": "rollback"}), 200)
		f.call(t, "POST", "/api/v1/patches/key-redemptions", "", staleProof, 403)
	}
	rolled := func(want bool) {
		list := f.call(t, "GET", f.path+"/patches", f.reader, nil, 200)
		for _, p := range elems(list["patches"]) {
			if fmt.Sprint(p["id"]) == a.pid {
				if p["is_rolled_back"] != want {
					t.Fatalf("rollback projection got %v, want %v", p["is_rolled_back"], want)
				}
				return
			}
		}
		t.Fatal("missing patch")
	}
	rolled(true)
	f.call(t, "POST", f.path+"/patches/"+a.pid+"/rollforward", f.owner, f.mut(obj{"action": "rollforward"}), 200)
	rolled(false)
	f.rotate(t)
	base := f.check(t, 200)["grant"].(obj)
	if base["statement_sha256"] != nil || base["descriptor"].(obj)["offline_valid_until"] != nil {
		t.Fatal("paid assignment resurrected")
	}
	reassigned := f.call(t, "POST", f.path+"/selections", f.owner, f.assignBody(base, "pro", b.cap), 200)["grant"].(obj)
	f.prior = obj{"generation": reassigned["generation"], "delegation_sha256": reassigned["delegation_sha256"], "epoch": reassigned["descriptor"].(obj)["epoch"], "grant_sha256": v3.GrantDigest(reassigned)}
	if f.native {
		// The first commit attempt accepted paid delivery. The real retry loop
		// invokes the same callback again, now observing an inactive platform.
		f.fault.inject(2, func(ctx context.Context, id int, callback func(*db.AuthorityTx) error) error {
			first := true
			return f.db.AuthorityTransaction(ctx, id, func(tx *db.AuthorityTx) error {
				if first {
					first = false
					if err := callback(tx); err != nil {
						return err
					}
					return &pgconn.PgError{Code: "40001"}
				}
				if err := tx.Exec(`UPDATE v3_platforms SET active=FALSE WHERE release_id=$1`, id); err != nil {
					return err
				}
				return callback(tx)
			})
		})
	} else {
		f.call(t, "PATCH", f.path, f.owner, f.mut(obj{"platform": f.target["platform"], "arches": []any{f.target["arch"]}, "status": "inactive"}), 200)
	}
	retired := f.check(t, 200)
	tombstone := retired["grant"].(obj)
	if retired["delivery"] != nil || tombstone["statement_sha256"] != nil || tombstone["descriptor"].(obj)["epoch"] != revNext(f.prior["epoch"]) {
		t.Fatal("inactive platform returned stale paid assignment")
	}
	f.call(t, "POST", "/api/v1/patches/key-challenges", "", f.challengeBody("enroll", nil, f.kid), 403)
	f.call(t, "POST", "/api/v1/patches/key-challenges", "", f.challengeBody(action, reassigned, keyID), 403)

}
func (f *serviceFixture) assignmentRevocation(t *testing.T) {
	base := f.check(t, 200)["grant"].(obj)
	f.enroll(t)
	patch := f.patch(t, "A", "0")
	next := clone(f.delegation)
	next["generation"] = "2"
	next["revoked_key_ids"] = []any{f.artifact.id}
	replacement := newSigner(t)
	entry := elems(next["roles"].(obj)["patch-artifact"])[0]
	for k, v := range replacement.entry() {
		entry[k] = v
	}
	addSignerHistory(next, replacement.id, "patch-artifact")
	revoke := clone(f.cas)
	revoke["trust"] = f.trust
	revoke["packages"] = []any{}
	revoke["delegation"] = f.root.env("update-delegation", next)

	// Pause before acquiring the release lock so either backend can commit
	// the competing request while the first handler is still running.
	pause := func(at int, method, path string, body obj, want int) func() obj {
		t.Helper()
		ready, resume := make(chan struct{}), make(chan struct{})
		f.fault.inject(at, func(ctx context.Context, id int, callback func(*db.AuthorityTx) error) error {
			close(ready)
			select {
			case <-resume:
				return f.db.AuthorityTransaction(ctx, id, callback)
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		var status int
		var raw []byte
		done := make(chan struct{})
		go func() {
			defer close(done)
			status, raw = f.request(t, method, path, f.owner, "application/json", data(body))
		}()
		finish := sync.OnceFunc(func() {
			close(resume)
			<-done
		})
		t.Cleanup(finish)
		select {
		case <-ready:
		case <-done:
			t.Fatalf("%s returned %d before transaction %d", path, status, at)
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not reach transaction %d", path, at)
		}
		return func() obj {
			t.Helper()
			finish()
			if status != want {
				t.Fatalf("%s returned %d, want %d", path, status, want)
			}
			return readObj(string(raw))
		}
	}

	// Admission has verified the new delegation but has yet to publish it.
	commitRevocation := pause(2, "PUT", f.path+"/update-authority", revoke, 200)
	path := f.path + "/selections"
	assign := f.assignBody(base, "pro", patch.cap)
	receipt := f.call(t, "POST", path, f.owner, assign, 200)
	paid := f.check(t, 200)
	grant := paid["grant"].(obj)
	if !same(grant, receipt["grant"]) || grant["statement_sha256"] != patch.digest {
		t.Fatal("assignment did not commit under the original authority")
	}
	key := val(paid["delivery"].(obj)["encryption"].(obj), "key_id")
	challenge := f.call(t, "POST", "/api/v1/patches/key-challenges", "", f.challengeBody("native-key", grant, key), 200)
	proof := f.proof(t, challenge["challenge"].(obj))
	commitAssignment := pause(1, "POST", path, f.assignBody(grant, "pro", patch.cap), 409)
	commitRevocation()
	if commitAssignment()["code"] != "authority_conflict" {
		t.Fatal("pending assignment did not reject the stale generation")
	}
	f.call(t, "POST", "/api/v1/patches/key-redemptions", "", proof, 403)
	if !same(f.call(t, "POST", path, f.owner, assign, 200), receipt) {
		t.Fatal("historical assignment receipt changed")
	}
	current := f.check(t, 200)
	free := current["grant"].(obj)
	digest := v3.Hash(v3.Canonical(next))
	if current["delivery"] != nil || free["statement_sha256"] != nil || free["generation"] != "2" || free["delegation_sha256"] != digest || free["descriptor"].(obj)["epoch"] != "1" {
		t.Fatal("revocation did not reset the assignment to BASE under the new authority")
	}
	f.cas = obj{"expected_generation": "2", "expected_delegation_sha256": digest}
	if f.call(t, "POST", path, f.owner, f.assignBody(free, "pro", patch.cap), 403)["code"] != "signer_revoked" {
		t.Fatal("current authority did not reject the revoked artifact signer")
	}
	if !same(f.check(t, 200)["grant"], free) {
		t.Fatal("rejected reassignment changed BASE")
	}
}

func TestV3ServiceSQLite(t *testing.T) {
	t.Run("activation_groups", func(t *testing.T) { newServiceFixture(t, newAPIFixture(t), true).activationGroups(t) })
	t.Run("assignment_revocation", func(t *testing.T) { newServiceFixture(t, newAPIFixture(t), true).assignmentRevocation(t) })
	t.Run("release_admission", func(t *testing.T) { newServiceFixture(t, newAPIFixture(t), true).releaseAdmission(t) })
	t.Run("upload_retry", func(t *testing.T) { newServiceFixture(t, newAPIFixture(t), true).artifactUploadRetry(t) })
	t.Run(v3.IOSAOTLink, func(t *testing.T) { newServiceFixtureForRuntime(t, newAPIFixture(t), v3.IOSAOTLink).lifecycle(t) })
	for _, native := range []bool{true, false} {
		t.Run(map[bool]string{true: "native", false: "interpreter"}[native], func(t *testing.T) { newServiceFixture(t, newAPIFixture(t), native).lifecycle(t) })
	}
}
func TestV3ServicePostgres(t *testing.T) {
	dsn := os.Getenv("SHOREBIRD_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("SHOREBIRD_REQUIRE_POSTGRES") == "1" {
			t.Fatal("mandatory PostgreSQL database unavailable")
		}
		t.Skip("set SHOREBIRD_TEST_POSTGRES_DSN to a disposable database")
	}
	for _, run := range []string{"activation_groups", "release_admission", "upload_retry", "assignment_revocation", "native", "interpreter", v3.IOSAOTLink} {
		t.Run(run, func(t *testing.T) {
			ctx := context.Background()
			conn := get(pgx.Connect(ctx, dsn))
			defer conn.Close(ctx)
			schema := "p4_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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
			api := newAPIFixtureForStore(t, store, "")
			if run == v3.IOSAOTLink {
				newServiceFixtureForRuntime(t, api, run).lifecycle(t)
				return
			}
			f := newServiceFixture(t, api, run != "interpreter")
			switch run {
			case "activation_groups":
				f.activationGroups(t)
			case "assignment_revocation":
				f.assignmentRevocation(t)
			case "release_admission":
				f.releaseAdmission(t)
			case "upload_retry":
				f.artifactUploadRetry(t)
			default:
				f.lifecycle(t)
			}
		})
	}
}
