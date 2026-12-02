package handlers

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"github.com/google/uuid"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v3 "github.com/shorebird-server/internal/selection/v3"
)

func TestV3ServiceProviderTLSAndRedaction(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Store(true) }))
	defer other.Close()
	var calls atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-fixture-credential" {
			t.Error("missing provider credential")
		}
		if calls.Add(1) == 1 {
			http.Redirect(w, r, other.URL, 307)
			return
		}
		http.Error(w, "secret-fixture-key upstream stack", 403)
	}))
	defer origin.Close()
	cfg := V3ReleaseConfig{InterpreterProviderURL: origin.URL, InterpreterProviderToken: "secret-fixture-credential"}
	// Empty custom trust rejects the test CA even when the configured hostname matches.
	cfg.providerTransport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if key, e := cfg.resolve(context.Background(), obj{}); len(key) > 0 || e != v3.Error("key_unavailable") {
		t.Fatal("untrusted TLS succeeded")
	}
	if calls.Load() != 0 {
		t.Fatal("called untrusted origin")
	}
	cfg.providerTransport = origin.Client().Transport
	for i := 0; i < 2; i++ {
		key, e := cfg.resolve(context.Background(), obj{})
		if len(key) > 0 || e != v3.Error("key_unavailable") {
			t.Fatal("provider failure leaked data")
		}
	}
	if leaked.Load() || calls.Load() != 2 {
		t.Fatal("provider followed redirect")
	}
}

func TestV3ServiceConfiguredProvider(t *testing.T) {
	fixture := func(name string) []byte {
		t.Helper()
		return get(os.ReadFile(filepath.Join("..", "..", "..", "testdata", "first-party-tls", "certificates", name)))
	}
	pair := get(tls.X509KeyPair(fixture("provider-ip-leaf.pem"), fixture("provider-ip-leaf-key.pem")))
	peer := func(fn http.HandlerFunc) *httptest.Server {
		s := httptest.NewUnstartedServer(fn)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	var leaked, requests atomic.Int32
	foreign := peer(func(w http.ResponseWriter, r *http.Request) { leaked.Add(1) })
	provider := peer(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer fixture-secret" {
			t.Error("credentialed fixed provider POST")
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, foreign.URL+"/resolve", 307)
			return
		}
		w.Write(bytes.Repeat([]byte{7}, 32))
	})
	path := filepath.Join(t.TempDir(), "provider.json")
	app := uuid.NewString()
	b64 := base64.StdEncoding.EncodeToString
	config := func(address string) obj {
		return obj{"audience": "https://updates.example.test", "apps": obj{app: obj{"root": b64([]byte("pin")), "minimum_build_delegations": 1, "releases": obj{"v3": obj{"interpreter_provider_url": address, "interpreter_provider_token": "fixture-secret", "interpreter_provider_ca_der": b64(fixture("provider-ca.der"))}}}}}
	}
	load := func(raw string) (V3ReleaseConfig, error) {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		c, e := LoadV3Config(path)
		if e != nil {
			return V3ReleaseConfig{}, e
		}
		return c.Apps[app].Releases["v3"], nil
	}
	raw := data(config(provider.URL + "/resolve"))
	cfg := get(load(raw))
	key, e := cfg.resolve(context.Background(), obj{})
	if e != nil || len(key) != 32 {
		t.Fatal("private resolver failed", e)
	}
	clear(key)
	root := *cfg.providerRoot
	root.NotAfter = time.Now()
	cfg.providerRoot = &root
	denied := func(cfg V3ReleaseConfig) {
		t.Helper()
		if key, e := cfg.resolve(context.Background(), obj{}); e != v3.Error("key_unavailable") || len(key) != 0 {
			t.Fatal("expected redacted provider rejection")
		}
	}
	denied(cfg)
	wrongCA := strings.Replace(raw, b64(fixture("provider-ca.der")), b64(fixture("update-ca.der")), 1)
	denied(get(load(wrongCA)))
	denied(get(load(strings.Replace(raw, "127.0.0.1", "localhost", 1))))
	absent := config(provider.URL + "/resolve")
	release := absent["apps"].(obj)[app].(obj)["releases"].(obj)["v3"].(obj)
	delete(release, "interpreter_provider_ca_der")
	denied(get(load(data(absent))))
	if requests.Load() != 1 {
		t.Fatal("unapproved provider received a credential")
	}
	denied(get(load(data(config(provider.URL + "/redirect")))))
	if leaked.Load() != 0 || requests.Load() != 2 {
		t.Fatal("resolver followed credentialed redirect")
	}
	for _, invalid := range []string{
		strings.Replace(raw, `"interpreter_provider_ca_der":`, `"interpreter_provider_ca_der":null,"interpreter_provider_ca_der":`, 1),
		strings.Replace(raw, `"interpreter_provider_ca_der"`, `"Interpreter_provider_ca_der"`, 1),
		strings.Replace(raw, `"`+b64(fixture("provider-ca.der"))+`"`, `null`, 1),
		strings.Replace(raw, `"`+b64(fixture("provider-ca.der"))+`"`, `""`, 1),
		strings.Replace(raw, b64(fixture("provider-ca.der")), b64(fixture("provider-ip-leaf.der")), 1),
		strings.Replace(raw, "/resolve", "/resolve?", 1),
		strings.Replace(raw, "/resolve", "/resolve#", 1),
		strings.Replace(raw, "fixture-secret", "", 1),
		strings.Replace(raw, `"apps":`, `"Apps":`, 1),
	} {
		if _, e := load(invalid); e == nil {
			t.Fatal("accepted invalid protected configuration")
		}
	}
}
