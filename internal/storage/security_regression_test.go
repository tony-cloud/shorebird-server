package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPutImmutableCollisionWithDifferentBytesRefused(t *testing.T) {
	ctx := context.Background()
	store, err := NewLocalStore(t.TempDir(), "https://updates.test", "test-secret")
	if err != nil {
		t.Fatal(err)
	}

	orig := []byte("original-approved-artifact")
	origSum := sha256.Sum256(orig)
	origDigest := hex.EncodeToString(origSum[:])
	key := ImmutableName("packages", origDigest)

	if err := store.PutImmutable(ctx, key, bytes.NewReader(orig), int64(len(orig)), origDigest); err != nil {
		t.Fatalf("initial PutImmutable failed: %v", err)
	}

	// Idempotent retry with exact bytes succeeds.
	if err := store.PutImmutable(ctx, key, bytes.NewReader(orig), int64(len(orig)), origDigest); err != nil {
		t.Fatalf("idempotent PutImmutable retry failed: %v", err)
	}

	// Collision with different bytes (same length and different length) must be refused without overwriting.
	for _, bad := range [][]byte{
		[]byte("tampered-approved-artifact"),
		[]byte("short"),
		append(append([]byte(nil), orig...), '!'),
	} {
		if err := store.PutImmutable(ctx, key, bytes.NewReader(bad), int64(len(orig)), origDigest); !errors.Is(err, ErrImmutable) {
			t.Fatalf("expected ErrImmutable for colliding payload %q, got %v", bad, err)
		}
	}

	// Pre-existing corrupted/tampered file at final key must cause PutImmutable and PromoteImmutable to fail without overwriting.
	target, err := store.objectPath("releases", key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("corrupted-on-disk-contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.PutImmutable(ctx, key, bytes.NewReader(orig), int64(len(orig)), origDigest); !errors.Is(err, ErrImmutable) {
		t.Fatalf("PutImmutable overwrote or accepted corrupted existing file: %v", err)
	}
	if err := store.UploadObject(ctx, "staging-v3/packages/s1", bytes.NewReader(orig), int64(len(orig)), "application/octet-stream", false); err != nil {
		t.Fatal(err)
	}
	if err := PromoteImmutable(ctx, store, "staging-v3/packages/s1", key, int64(len(orig)), origDigest); !errors.Is(err, ErrImmutable) {
		t.Fatalf("PromoteImmutable overwrote or accepted corrupted existing file: %v", err)
	}
	onDisk, err := os.ReadFile(target)
	if err != nil || string(onDisk) != "corrupted-on-disk-contents" {
		t.Fatalf("existing final key was modified on conflict: %q (%v)", onDisk, err)
	}
}

func TestS3PutImmutablePreconditionConflictWithDifferentBytesRefused(t *testing.T) {
	want := []byte("approved-s3-object")
	sum := sha256.Sum256(want)
	digest := hex.EncodeToString(sum[:])
	wrong := []byte("different-existing")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("location") {
			w.Header().Set("Content-Type", "application/xml")
			io.WriteString(w, `<LocationConstraint>us-east-1</LocationConstraint>`)
			return
		}
		if r.Method == http.MethodPut {
			if r.Header.Get("If-None-Match") != "*" {
				t.Error("expected If-None-Match: *")
			}
			w.WriteHeader(http.StatusPreconditionFailed)
			io.WriteString(w, `<Error><Code>PreconditionFailed</Code></Error>`)
			return
		}
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Length", fmt.Sprint(len(wrong)))
			w.Header().Set("ETag", `"etag"`)
			w.Header().Set("Last-Modified", "Wed, 01 Jan 2025 00:00:00 GMT")
			w.Write(wrong)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer server.Close()

	store, err := NewS3Store(strings.TrimPrefix(server.URL, "http://"), "test-access", "test-secret", "releases", "patches", false)
	if err != nil {
		t.Fatal(err)
	}
	key := ImmutableName("packages", digest)
	if err := store.PutImmutable(context.Background(), key, bytes.NewReader(want), int64(len(want)), digest); !errors.Is(err, ErrImmutable) {
		t.Fatalf("expected ErrImmutable when existing S3 object has different bytes, got %v", err)
	}
}

func TestLocalStorePathTraversalAndControlCharsRefused(t *testing.T) {
	ctx := context.Background()
	store, err := NewLocalStore(t.TempDir(), "https://updates.test", "test-secret")
	if err != nil {
		t.Fatal(err)
	}

	badKeys := []string{
		"",
		".",
		"..",
		"../secret",
		"a/../../secret",
		"a/../b",
		"a/./b",
		"/etc/passwd",
		"a//b",
		"a/",
		"/a",
		`a\b`,
		`..\secret`,
		"a\x00b",
		"a\nb",
		"a\rb",
		"a\tb",
	}

	for _, key := range badKeys {
		if err := store.UploadObject(ctx, key, strings.NewReader("x"), 1, "application/octet-stream", false); err == nil {
			t.Errorf("UploadObject accepted bad key %q", key)
		}
		if rc, err := store.GetObject(ctx, key, false); err == nil {
			rc.Close()
			t.Errorf("GetObject accepted bad key %q", key)
		}
		if _, err := store.GeneratePresignedUploadURL(ctx, key, false, time.Minute); err == nil {
			t.Errorf("GeneratePresignedUploadURL accepted bad key %q", key)
		}
		if _, err := store.GeneratePresignedUploadURL(ctx, key, false, time.Minute, 10); err == nil {
			t.Errorf("GeneratePresignedUploadURL(sized) accepted bad key %q", key)
		}
		if _, err := store.GeneratePresignedDownloadURL(ctx, key, false, time.Minute); err == nil {
			t.Errorf("GeneratePresignedDownloadURL accepted bad key %q", key)
		}
		exp := time.Now().Add(time.Minute).Unix()
		if store.ValidateDownloadToken("releases", key, store.signDownload("releases", key, exp), exp) {
			t.Errorf("ValidateDownloadToken accepted bad key %q", key)
		}
		if store.ValidateUploadToken("releases", key, store.signUpload("releases", key, exp), exp) {
			t.Errorf("ValidateUploadToken accepted bad key %q", key)
		}
		if ok, err := PatchObjectComplete(ctx, store, key, 1); ok || err == nil {
			t.Errorf("PatchObjectComplete accepted bad key %q (ok=%v err=%v)", key, ok, err)
		}
	}

	// Invalid scopes must also be refused by objectPath and token validators.
	exp := time.Now().Add(time.Minute).Unix()
	for _, badScope := range []string{"", "../etc", "other", "releases/sub"} {
		if _, err := store.objectPath(badScope, "file.bin"); err == nil {
			t.Errorf("objectPath accepted bad scope %q", badScope)
		}
		if store.ValidateDownloadToken(badScope, "file.bin", store.signDownload(badScope, "file.bin", exp), exp) {
			t.Errorf("ValidateDownloadToken accepted bad scope %q", badScope)
		}
		if store.ValidateUploadToken(badScope, "file.bin", store.signUpload(badScope, "file.bin", exp), exp) {
			t.Errorf("ValidateUploadToken accepted bad scope %q", badScope)
		}
	}
}

func TestLocalStoreSymlinkEscapeAndAliasingRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlinks")
	}
	ctx := context.Background()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret-outside"), 0o600); err != nil {
		t.Fatal(err)
	}

	baseDir := t.TempDir()
	store, err := NewLocalStore(baseDir, "https://updates.test", "test-secret")
	if err != nil {
		t.Fatal(err)
	}
	releasesRoot := filepath.Join(baseDir, "releases")

	// 1. Directory symlink escaping outside baseDir.
	if err := os.Symlink(outsideDir, filepath.Join(releasesRoot, "escape-dir")); err != nil {
		t.Fatal(err)
	}
	if rc, err := store.GetObject(ctx, "escape-dir/secret.txt", false); err == nil {
		rc.Close()
		t.Fatal("GetObject followed escaping directory symlink")
	}
	if err := store.UploadObject(ctx, "escape-dir/pwned.txt", strings.NewReader("pwned"), 5, "application/octet-stream", false); err == nil {
		t.Fatal("UploadObject wrote through escaping directory symlink")
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "pwned.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("UploadObject created file outside baseDir")
	}

	// 2. Direct file symlink pointing outside baseDir.
	if err := os.Symlink(outsideFile, filepath.Join(releasesRoot, "escape-file")); err != nil {
		t.Fatal(err)
	}
	if rc, err := store.GetObject(ctx, "escape-file", false); err == nil {
		rc.Close()
		t.Fatal("GetObject followed escaping file symlink")
	}
	if ok, err := PatchObjectComplete(ctx, store, "escape-file", int64(len("top-secret-outside"))); ok || err == nil {
		t.Fatalf("PatchObjectComplete accepted symlink: ok=%v err=%v", ok, err)
	}

	// 3. Intra-store symlink aliasing an immutable key to a mutable staging object must be refused!
	payload := []byte("mutable-staging-content")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	if err := store.UploadObject(ctx, "staging-v3/packages/mutable", bytes.NewReader(payload), int64(len(payload)), "application/octet-stream", false); err != nil {
		t.Fatal(err)
	}
	immDir := filepath.Join(releasesRoot, "immutable-v3", "packages")
	if err := os.MkdirAll(immDir, 0o700); err != nil {
		t.Fatal(err)
	}
	immKey := ImmutableName("packages", digest)
	if err := os.Symlink(filepath.Join(releasesRoot, "staging-v3", "packages", "mutable"), filepath.Join(immDir, digest)); err != nil {
		t.Fatal(err)
	}
	if rc, err := store.GetObject(ctx, immKey, false); err == nil {
		rc.Close()
		t.Fatal("GetObject followed intra-store symlink for immutable object")
	}
	if err := store.PutImmutable(ctx, immKey, bytes.NewReader(payload), int64(len(payload)), digest); err == nil {
		t.Fatal("PutImmutable accepted symlinked immutable target")
	}
	if err := PromoteImmutable(ctx, store, "staging-v3/packages/mutable", immKey, int64(len(payload)), digest); err == nil {
		t.Fatal("PromoteImmutable adopted symlinked immutable target")
	}

	// 4. Symlinked build directory must not allow RemoveFailedBuild to delete outside baseDir.
	buildID := "11111111-1111-1111-1111-111111111111"
	objID := "22222222-2222-2222-2222-222222222222"
	outsideBuildTarget := filepath.Join(outsideDir, objID)
	if err := os.WriteFile(outsideBuildTarget, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(releasesRoot, "builds", buildID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(releasesRoot, "builds", buildID, "patch")); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveFailedBuild(ctx, "builds/"+buildID+"/patch/"+objID); err == nil {
		t.Fatal("RemoveFailedBuild deleted file through symlink")
	}
	if _, err := os.Stat(outsideBuildTarget); err != nil {
		t.Fatal("RemoveFailedBuild removed outside file")
	}
}

func TestReservedImmutablePrefixBypassRefused(t *testing.T) {
	ctx := context.Background()
	local, err := NewLocalStore(t.TempDir(), "https://updates.test", "test-secret")
	if err != nil {
		t.Fatal(err)
	}
	s3 := &S3Store{uploadProxy: UploadProxyConfig{BaseURL: "https://updates.test", Secret: "test-secret"}}
	digest := strings.Repeat("a", 64)

	reservedVariants := []string{
		"immutable-v3",
		"/immutable-v3",
		"immutable-v3/packages/" + digest,
		"/immutable-v3/packages/" + digest,
		"///immutable-v3//packages/" + digest,
		`immutable-v3\packages\` + digest,
		"staging-v3/../immutable-v3/packages/" + digest,
		"../../immutable-v3/packages/" + digest,
	}

	for _, key := range reservedVariants {
		if !reservedObject(key) {
			t.Errorf("reservedObject failed to block %q", key)
		}
		if err := local.UploadObject(ctx, key, strings.NewReader("evil"), 4, "application/octet-stream", false); !errors.Is(err, ErrImmutable) {
			t.Errorf("LocalStore.UploadObject did not return ErrImmutable for %q: %v", key, err)
		}
		if err := s3.UploadObject(ctx, key, strings.NewReader("evil"), 4, "application/octet-stream", false); !errors.Is(err, ErrImmutable) {
			t.Errorf("S3Store.UploadObject did not return ErrImmutable for %q: %v", key, err)
		}
		if _, err := local.GeneratePresignedUploadURL(ctx, key, false, time.Minute, 4); err == nil {
			t.Errorf("LocalStore.GeneratePresignedUploadURL issued grant for reserved key %q", key)
		}
		if _, err := local.StagingURL(key, time.Now().Add(time.Minute).Unix(), 4); err == nil {
			t.Errorf("LocalStore.StagingURL issued grant for reserved key %q", key)
		}
	}
}

func TestLocalPresignedGrantsFailClosedAndEnforceHMAC(t *testing.T) {
	ctx := context.Background()

	// Empty uploadSecret must fail closed for BOTH upload and download grants.
	noSecret, err := NewLocalStore(t.TempDir(), "https://updates.test", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noSecret.GeneratePresignedUploadURL(ctx, "staging-v3/patches/a", false, time.Minute); err == nil {
		t.Fatal("unsigned upload URL generated without secret")
	}
	if _, err := noSecret.GeneratePresignedUploadURL(ctx, "staging-v3/patches/a", false, time.Minute, 10); err == nil {
		t.Fatal("sized upload URL generated without secret")
	}
	if noSecret.ValidateUploadToken("releases", "staging-v3/patches/a", "", 0) {
		t.Fatal("ValidateUploadToken accepted empty token without secret")
	}
	if noSecret.ValidateUploadToken("releases", "staging-v3/patches/a", "any", time.Now().Add(time.Minute).Unix()) {
		t.Fatal("ValidateUploadToken accepted token without secret")
	}

	store, err := NewLocalStore(t.TempDir(), "https://updates.test", "strong-signing-secret")
	if err != nil {
		t.Fatal(err)
	}
	// Non-positive expiry must fail for both upload and download.
	for _, exp := range []time.Duration{0, -time.Second} {
		if _, err := store.GeneratePresignedUploadURL(ctx, "staging-v3/patches/a", false, exp); err == nil {
			t.Errorf("GeneratePresignedUploadURL accepted expiry %v", exp)
		}
		if _, err := store.GeneratePresignedDownloadURL(ctx, "staging-v3/patches/a", false, exp); err == nil {
			t.Errorf("GeneratePresignedDownloadURL accepted expiry %v", exp)
		}
	}

	// Valid upload and download grants cannot be cross-used or tampered.
	dlRaw, err := store.GeneratePresignedDownloadURL(ctx, "apps/a/file.bin", false, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	dlURL, err := url.Parse(dlRaw)
	if err != nil {
		t.Fatal(err)
	}
	dlExp, _ := strconv.ParseInt(dlURL.Query().Get("expires"), 10, 64)
	dlTok := dlURL.Query().Get("token")
	if !store.ValidateDownloadToken("releases", "apps/a/file.bin", dlTok, dlExp) {
		t.Fatal("valid download token rejected")
	}
	// Cross-scope, cross-key, tampered expiry, tampered token, and download-as-upload must fail.
	if store.ValidateDownloadToken("patches", "apps/a/file.bin", dlTok, dlExp) {
		t.Fatal("cross-scope download token accepted")
	}
	if store.ValidateDownloadToken("releases", "apps/a/other.bin", dlTok, dlExp) {
		t.Fatal("cross-key download token accepted")
	}
	if store.ValidateDownloadToken("releases", "apps/a/file.bin", dlTok, dlExp+1) {
		t.Fatal("tampered-expiry download token accepted")
	}
	if store.ValidateDownloadToken("releases", "apps/a/file.bin", dlTok+"x", dlExp) {
		t.Fatal("tampered download token accepted")
	}
	if store.ValidateUploadToken("releases", "apps/a/file.bin", dlTok, dlExp) {
		t.Fatal("download token accepted as upload token")
	}

	// Expired download & upload tokens must fail even with valid HMAC.
	past := time.Now().Add(-time.Second).Unix()
	if store.ValidateDownloadToken("releases", "apps/a/file.bin", store.signDownload("releases", "apps/a/file.bin", past), past) {
		t.Fatal("expired download token accepted")
	}
	if store.ValidateUploadToken("releases", "apps/a/file.bin", store.signUpload("releases", "apps/a/file.bin", past), past) {
		t.Fatal("expired upload token accepted")
	}
}
