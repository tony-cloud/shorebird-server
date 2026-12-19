package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestGitHubActionsOrigin(t *testing.T) {
	for _, origin := range []string{
		"", "http://localhost:8080", "https://", "https://:123", "https://x:", "https://x:0", "https://x:65536",
		"https://username:password@server.test", "https://@server.test", "https://[bad]", "https://x..test",
		"https://server.test//", "https://server.test/auth", "https://server.test/%2f",
		"https://server.test?", "https://server.test?k=v", "https://server.test#", "https://server.test#fragment",
	} {
		if _, err := NewGitHubActionsVerifier(origin, nil); err == nil {
			t.Errorf("accepted invalid origin %q", origin)
		}
	}
	for origin, want := range map[string]string{
		"https://server.test": "https://server.test/auth", "https://Example.test:8443/": "https://example.test:8443/auth",
		"https://[2001:0DB8::001]:443": "https://[2001:0db8::001]/auth",
		"https://CI.example:443/":      "https://ci.example/auth", "https://[::1]:8443/": "https://[::1]:8443/auth",
	} {
		v, err := NewGitHubActionsVerifier(origin, nil)
		if err != nil || v.Audience() != want {
			t.Errorf("wrong origin %q: %v", origin, err)
		}
	}
	if (*GitHubActionsVerifier)(nil).Audience() != "" {
		t.Fatal("disabled verifier has an audience")
	}
}

type keyTransport func(*http.Request) (*http.Response, error)

func (f keyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func keyResponse(body string) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}
}

func testJWK(t *testing.T, kid string, bits int) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGitHubActionsJWKS(t *testing.T) {
	good := testJWK(t, "key", 2048)
	list := func(keys string) string { return `{"keys":[` + keys + `]}` }
	for kind, body := range map[string]string{
		"malformed": `{"keys":`, "empty": list(""), "trailing": list(good) + "{}",
		"oversize":     list(good) + strings.Repeat(" ", 1<<20),
		"duplicate id": list(good + "," + good), "duplicate member": list(`{"kid":"other",` + good[1:]),
		"empty id": list(strings.Replace(good, `"key"`, `""`, 1)),
		"weak":     list(testJWK(t, "weak", 1024)), "use": list(strings.Replace(good, `"sig"`, `"enc"`, 1)),
		"alg": list(strings.Replace(good, "RS256", "RS512", 1)), "ops": list(`{"key_ops":["sign"],` + good[1:]),
		"even exponent": list(strings.Replace(good, `"e":"AQAB"`, `"e":"Ag"`, 1)),
		"private":       list(`{"d":"AQ",` + good[1:]),
	} {
		t.Run(kind, func(t *testing.T) {
			v, _ := NewGitHubActionsVerifier("https://server.test", keyTransport(func(*http.Request) (*http.Response, error) {
				return keyResponse(body), nil
			}))
			if _, err := v.fetchKeys(t.Context()); err == nil {
				t.Fatal("malformed key set was accepted")
			}
		})
	}
	attempts := 0
	v, _ := NewGitHubActionsVerifier("https://server.test", keyTransport(func(*http.Request) (*http.Response, error) {
		attempts++
		res := keyResponse(list(good))
		res.StatusCode, res.Header = 302, http.Header{"Location": {"https://other.test/"}}
		return res, nil
	}))
	if _, err := v.fetchKeys(t.Context()); err == nil || attempts != 1 {
		t.Fatal("followed a redirect or trusted a redirect body")
	}
}

func TestGitHubActionsCache(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	calls := 0
	body := `{"keys":[` + testJWK(t, "one", 2048) + `]}`
	v, _ := NewGitHubActionsVerifier("https://server.test", keyTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.String() != "https://token.actions.githubusercontent.com/.well-known/jwks" || r.Header.Get("Authorization") != "" {
			t.Fatal("unexpected JWKS request")
		}
		if body == "" {
			return nil, errors.New("private network error")
		}
		return keyResponse(body), nil
	}))
	v.now = func() time.Time { return now }
	check := func(id string, want error, requests int) {
		t.Helper()
		key, err := v.signingKey(ctx, id)
		if err != want || (key != nil) != (want == nil) || calls != requests {
			t.Fatalf("key %s got %v after %d requests, want %v after %d", id, err, calls, want, requests)
		}
	}
	check("one", nil, 1)
	check("one", nil, 1)
	body = `{"keys":[` + testJWK(t, "two", 2048) + `]}`
	check("two", nil, 2)
	check("one", errInvalidSubject, 2)
	now = now.Add(31 * time.Second)
	check("not-there", errInvalidSubject, 3)
	check("another", errInvalidSubject, 3)
	now = now.Add(31 * time.Second)
	body = ""
	check("unavailable", ErrGitHubKeysUnavailable, 4)
	check("two", nil, 4)
	check("unknown", ErrGitHubKeysUnavailable, 4)
	now = now.Add(5 * time.Minute)
	check("two", ErrGitHubKeysUnavailable, 5)
	check("two", ErrGitHubKeysUnavailable, 5)
	body = `{"keys":[` + testJWK(t, "three", 2048) + `]}`
	now = now.Add(16 * time.Second)
	check("three", nil, 6)
}

func TestGitHubActionsConcurrentRefresh(t *testing.T) {
	body := `{"keys":[` + testJWK(t, "one", 2048) + `]}`
	var calls atomic.Int32
	v, _ := NewGitHubActionsVerifier("https://server.test", keyTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return keyResponse(body), nil
	}))
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := v.signingKey(t.Context(), "one"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Errorf("expected one request, got %d", n)
	}
}

func TestGitHubActionsCanceledFetch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	body := `{"keys":[` + testJWK(t, "key", 2048) + `]}`
	calls := 0
	v, _ := NewGitHubActionsVerifier("https://server.test", keyTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			cancel()
			return nil, context.Canceled
		}
		return keyResponse(body), nil
	}))
	if _, err := v.signingKey(ctx, "key"); err != ErrGitHubKeysUnavailable {
		t.Fatal("expected canceled request to fail")
	}
	if _, err := v.signingKey(t.Context(), "key"); err != nil {
		t.Fatal("caller cancellation blocked subsequent key refresh")
	}
}
