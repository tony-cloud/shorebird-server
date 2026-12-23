package handlers

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/shorebird-server/internal/firstpartytls"
	v3 "github.com/shorebird-server/internal/selection/v3"
)

type V3ReleaseConfig struct {
	providerRoot             *x509.Certificate
	providerTransport        http.RoundTripper
	InterpreterProviderCA    string   `json:"interpreter_provider_ca_der,omitempty"`
	OnlineKeyID              string   `json:"online_key_id"`
	Signer                   []string `json:"signer"`
	NativeMaster             string   `json:"native_master"`
	InterpreterProviderURL   string   `json:"interpreter_provider_url"`
	InterpreterProviderToken string   `json:"interpreter_provider_token"`
}
type V3AppConfig struct {
	Root     string                     `json:"root"`
	Minimum  int64                      `json:"minimum_build_delegations"`
	Releases map[string]V3ReleaseConfig `json:"releases"`
}
type V3Config struct {
	Audience string                 `json:"audience"`
	Apps     map[string]V3AppConfig `json:"apps"`
}

func LoadV3Config(path string) (*V3Config, error) {
	if path == "" {
		return nil, nil
	}
	bad := errors.New("invalid selection protocol 3 service configuration")
	f, e := os.Open(path)
	if e != nil {
		return nil, bad
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) || !st.Mode().IsRegular() {
		return nil, bad
	}
	raw, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	defer clear(raw)
	var c V3Config
	doc, parseErr := v3.DecodeObject(raw, 1<<20)
	if e != nil || parseErr != nil || !validConfigFields(doc) || json.Unmarshal(raw, &c) != nil {
		return nil, bad
	}
	origin, e := url.Parse(c.Audience)
	if e != nil || origin.Scheme != "https" || origin.Host == "" || origin.Host != strings.ToLower(origin.Host) || origin.User != nil || c.Audience != "https://"+origin.Host || origin.Port() == "443" {
		return nil, bad
	}
	for app, p := range c.Apps {
		id, e := uuid.Parse(app)
		if e != nil || id.String() != app || p.Minimum <= 0 {
			return nil, bad
		}
		root, e := base64.StdEncoding.Strict().DecodeString(p.Root)
		if e != nil || len(root) == 0 || len(root) > v3.TrustLimit {
			return nil, bad
		}
		for version, r := range p.Releases {
			if r.NativeMaster != "" {
				m, e := base64.StdEncoding.Strict().DecodeString(r.NativeMaster)
				if e != nil || len(m) != 32 {
					return nil, bad
				}
				clear(m)
			}
			if r.InterpreterProviderURL != "" {
				u, e := url.Parse(r.InterpreterProviderURL)
				if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || r.InterpreterProviderToken == "" {
					return nil, bad
				}
			}
			if r.InterpreterProviderCA != "" {
				_, _, e := firstpartytls.Base(r.InterpreterProviderURL)
				if e != nil || r.InterpreterProviderToken == "" {
					return nil, bad
				}
				root, e := firstpartytls.Root(r.InterpreterProviderCA, time.Now())
				if e != nil {
					return nil, bad
				}
				pool := x509.NewCertPool()
				pool.AddCert(root)
				tr := keyHTTP.Transport.(*http.Transport).Clone()
				tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
				r.providerRoot, r.providerTransport = root, tr
				p.Releases[version] = r
			}
		}
	}
	return &c, nil
}

func configKeys(v obj, keys ...string) bool {
	if v == nil {
		return false
	}
	for k, x := range v {
		if x == nil || !slices.Contains(keys, k) {
			return false
		}
	}
	return true
}

func validConfigFields(doc obj) bool {
	if !configKeys(doc, "audience", "apps") {
		return false
	}
	apps, ok := doc["apps"].(obj)
	if !ok {
		return false
	}
	for _, app := range apps {
		p, _ := app.(obj)
		if !configKeys(p, "root", "minimum_build_delegations", "releases") {
			return false
		}
		releases, ok := p["releases"].(obj)
		if !ok {
			return false
		}
		for _, release := range releases {
			r, _ := release.(obj)
			if !configKeys(r, "online_key_id", "signer", "native_master", "interpreter_provider_url", "interpreter_provider_token", "interpreter_provider_ca_der") {
				return false
			}
			if ca, set := r["interpreter_provider_ca_der"]; set {
				value, ok := ca.(string)
				if !ok || value == "" {
					return false
				}
			}
			if signer, set := r["signer"]; set {
				args, ok := signer.([]any)
				if !ok {
					return false
				}
				for _, v := range args {
					if _, ok := v.(string); !ok {
						return false
					}
				}
			}
		}
	}
	return true
}

type limitedOutput struct {
	b   bytes.Buffer
	max int
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > w.max-w.b.Len() {
		return 0, errors.New("signer output limit")
	}
	return w.b.Write(p)
}
func (cfg V3ReleaseConfig) sign(ctx context.Context, p v3.Object) (v3.Object, error) {
	if len(cfg.Signer) == 0 {
		return nil, v3.Error("key_unavailable")
	}
	raw := v3.Canonical(p)
	args := append([]string(nil), cfg.Signer[1:]...)
	args = append(args, "--role", "online-selection", "--key-id", cfg.OnlineKeyID, "--message", "open-shorebird.online-selection-signature.v3:"+v3.Hash(raw))
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cfg.Signer[0], args...)
	var out limitedOutput
	out.max = 128
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil {
		return nil, v3.Error("key_unavailable")
	}
	return v3.Object{"payload": base64.StdEncoding.EncodeToString(raw), "signatures": []any{v3.Object{"key_id": cfg.OnlineKeyID, "signature": strings.TrimSpace(out.b.String())}}}, nil
}

var keyHTTP = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}}

func (cfg V3ReleaseConfig) resolve(ctx context.Context, b v3.Object) ([]byte, error) {
	denied := v3.Error("key_unavailable")
	if cfg.InterpreterProviderURL == "" || cfg.providerRoot != nil && !firstpartytls.ValidAt(cfg.providerRoot, time.Now()) {
		return nil, denied
	}
	req, e := http.NewRequestWithContext(ctx, "POST", cfg.InterpreterProviderURL, bytes.NewReader(v3.Canonical(b)))
	if e != nil {
		return nil, denied
	}
	req.Header.Set("Authorization", "Bearer "+cfg.InterpreterProviderToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	client := *keyHTTP
	if cfg.providerTransport != nil {
		client.Transport = cfg.providerTransport
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, denied
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, denied
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, 33))
	if e != nil || len(data) != 32 {
		clear(data)
		return nil, denied
	}
	return data, nil
}
