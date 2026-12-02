package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestImmutableLocal(t *testing.T) {
	ctx := context.Background()
	s, e := NewLocalStore(t.TempDir(), "https://example.test", "secret")
	if e != nil {
		t.Fatal(e)
	}
	raw := []byte("approved package")
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	key := ImmutableName("packages", digest)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e := s.PutImmutable(ctx, key, bytes.NewReader(raw), int64(len(raw)), digest); e != nil {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	if e := s.UploadObject(ctx, key, strings.NewReader("overwrite"), 9, "", false); e == nil {
		t.Fatal("unconditional write")
	}
	if _, e := s.GeneratePresignedUploadURL(ctx, key, false, 60, 9); e == nil {
		t.Fatal("issued upload grant for immutable name")
	}
	if e := s.PutImmutable(ctx, key, strings.NewReader("changed"), 7, digest); e == nil {
		t.Fatal("accepted conflict")
	}
	if e := verifyExisting(s, ctx, key, int64(len(raw)), digest); e != nil {
		t.Fatal(e)
	}
}
func TestImmutableS3ConditionalProtocol(t *testing.T) {
	raw := []byte("approved transport")
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	var puts atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("location") {
			w.Header().Set("Content-Type", "application/xml")
			io.WriteString(w, `<LocationConstraint>us-east-1</LocationConstraint>`)
			return
		}
		if r.Method == "PUT" {
			if r.Header.Get("If-None-Match") != "*" {
				t.Error("unconditional PUT")
			}
			n := puts.Add(1)
			if n == 2 {
				w.Header().Set("ETag", `"etag"`)
				return
			}
			status, code := 409, "ConditionalRequestConflict"
			if n > 2 {
				status = 412
				code = "PreconditionFailed"
			}
			w.WriteHeader(status)
			fmt.Fprintf(w, "<Error><Code>%s</Code><Message>conditional</Message></Error>", code)
			return
		}
		if r.Method == "GET" {
			w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
			w.Header().Set("ETag", `"etag"`)
			w.Header().Set("Last-Modified", "Wed, 01 Jan 2025 00:00:00 GMT")
			w.Write(raw)
			return
		}
		t.Errorf("unexpected %s", r.Method)
		w.WriteHeader(500)
	})
	server := httptest.NewServer(handler)
	defer server.Close()
	s, e := NewS3Store(strings.TrimPrefix(server.URL, "http://"), "public-test-access", "disposable-test-secret", "releases", "patches", false)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e := s.PutImmutable(context.Background(), ImmutableName("transports", digest), bytes.NewReader(raw), int64(len(raw)), digest); e != nil {
			t.Fatal(e)
		}
	}
	if puts.Load() != 3 {
		t.Fatal("expected conditional retry and existing-object verification", puts.Load())
	}
}

func TestStagingReceiptKeepsOriginalExpiry(t *testing.T) {
	local, e := NewLocalStore(t.TempDir(), "https://updates.test", "test-scoped-secret")
	if e != nil {
		t.Fatal(e)
	}
	cfg := UploadProxyConfig{BaseURL: "https://updates.test", Secret: "test-scoped-secret"}
	s3 := &S3Store{uploadProxy: cfg}
	expires := time.Now().Add(-time.Minute).Unix()
	for _, s := range []StagingGrant{local, s3} {
		raw, e := s.StagingURL("staging-v3/patches/test", expires, 12)
		if e != nil {
			t.Fatal(e)
		}
		u, e := url.Parse(raw)
		if e != nil {
			t.Fatal(e)
		}
		if u.Query().Get("expires") != strconv.FormatInt(expires, 10) || cfg.validate("releases", "staging-v3/patches/test", u.Query().Get("token"), expires, 12) {
			t.Fatal("historical retry extended the upload window")
		}
		if _, e = s.StagingURL("immutable-v3/packages/test", expires, 12); e == nil {
			t.Fatal("historical grant escaped staging")
		}
	}
}

func TestImmutableLocalAdoptionSyncsPublishedLink(t *testing.T) {
	s, e := NewLocalStore(t.TempDir(), "https://updates.test", "fixture")
	if e != nil {
		t.Fatal(e)
	}
	raw := []byte("package")
	sum := sha256.Sum256(raw)
	h := hex.EncodeToString(sum[:])
	key := ImmutableName("packages", h)
	s.syncDirectory = func(string) error { return fmt.Errorf("injected directory sync failure") }
	ctx := context.Background()
	if e = s.PutImmutable(ctx, key, bytes.NewReader(raw), int64(len(raw)), h); e == nil {
		t.Fatal("published unsynced link")
	}
	if e = PromoteImmutable(ctx, s, "missing-stage", key, int64(len(raw)), h); e == nil {
		t.Fatal("adopted unsynced link")
	}
	var synced []string
	s.syncDirectory = func(dir string) error { synced = append(synced, dir); return syncDir(dir) }
	if e = PromoteImmutable(ctx, s, "missing-stage", key, int64(len(raw)), h); e != nil {
		t.Fatal(e)
	}
	if len(synced) != 4 || synced[0] != filepath.Join(s.baseDir, "releases", "immutable-v3", "packages") || synced[3] != s.baseDir {
		t.Fatalf("directory chain %v", synced)
	}
}

func TestImmutableS3PromotionWithoutListBucket(t *testing.T) {
	raw := []byte("approved")
	sum := sha256.Sum256(raw)
	h := hex.EncodeToString(sum[:])
	key := ImmutableName("packages", h)
	for _, tc := range []struct {
		name                     string
		conflict, readable, okay bool
	}{{"create", false, false, true}, {"adopt after conflict", true, true, true}, {"conflict unreadable", true, false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			var puts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Has("location") {
					w.Header().Set("Content-Type", "application/xml")
					io.WriteString(w, "<LocationConstraint>us-east-1</LocationConstraint>")
					return
				}
				if r.Method == "PUT" {
					if r.Header.Get("If-None-Match") != "*" {
						t.Error("unconditional PUT")
					}
					puts.Add(1)
					if tc.conflict {
						w.WriteHeader(412)
						io.WriteString(w, "<Error><Code>PreconditionFailed</Code></Error>")
						return
					}
					w.Header().Set("ETag", `"etag"`)
					return
				}
				if strings.HasSuffix(r.URL.Path, key) && !(puts.Load() > 0 && tc.readable) {
					w.WriteHeader(403)
					io.WriteString(w, "<Error><Code>AccessDenied</Code></Error>")
					return
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
				w.Header().Set("ETag", `"etag"`)
				w.Header().Set("Last-Modified", "Wed, 01 Jan 2025 00:00:00 GMT")
				w.Write(raw)
			}))
			defer server.Close()
			s, e := NewS3Store(strings.TrimPrefix(server.URL, "http://"), "test-access", "disposable-test-secret", "releases", "patches", false)
			if e != nil {
				t.Fatal(e)
			}
			e = PromoteImmutable(context.Background(), s, "staging-v3/packages/fixture", key, int64(len(raw)), h)
			if puts.Load() != 1 || (e == nil) != tc.okay {
				t.Fatalf("conditional puts %d, error %v", puts.Load(), e)
			}
		})
	}
}
