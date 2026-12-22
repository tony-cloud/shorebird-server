package v3

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shorebird-server/internal/firstpartytls"
)

func TestFrozenPrivateTLS(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "testdata", "first-party-tls")
	file := func(name string) []byte {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	var manifest struct {
		Cases []struct {
			ID, Expected, Operation string
			Inputs                  map[string]json.RawMessage
		}
		ValidationTime time.Time `json:"validation_time"`
	}
	if e := json.Unmarshal(file("manifest.json"), &manifest); e != nil {
		t.Fatal(e)
	}
	count := 0
	for _, c := range manifest.Cases {
		if c.Operation == "delivery" {
			continue
		}
		count++
		t.Run(c.ID, func(t *testing.T) {
			field := func(key string) string {
				var val string
				if e := json.Unmarshal(c.Inputs[key], &val); e != nil {
					t.Fatal(e)
				}
				return val
			}
			now := manifest.ValidationTime
			if _, ok := c.Inputs["now"]; ok {
				now = must(time.Parse(time.RFC3339, field("now")))
			}
			var err error
			switch c.Operation {
			case "ca":
				_, err = firstpartytls.Root(string(file(field("value_file"))), now)
			case "yaml":
				_, err = checked(func() Object { return yamlObject(file(field("yaml_file")), now.Unix()) })
			case "origin":
				var origin, prefix string
				origin, prefix, err = firstpartytls.Base(field("base_url"))
				if c.Expected == "accept" && (origin != field("origin") || prefix != field("prefix")) {
					t.Fatal("origin/prefix mismatch")
				}
			case "tls":
				cert, e := firstpartytls.Root(base64.StdEncoding.EncodeToString(file(field("ca_der_file"))), now)
				if e != nil {
					err = e
					break
				}
				pair := must(tls.X509KeyPair(file(field("chain_pem_file")), file(field("key_pem_file"))))
				peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
				peer.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
				peer.StartTLS()
				defer peer.Close()
				pool := x509.NewCertPool()
				pool.AddCert(cert)
				session, e := tls.Dial("tcp", peer.Listener.Addr().String(), &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, Time: func() time.Time { return now }, ServerName: field("host")})
				err = e
				if e == nil {
					session.Close()
				}
			default:
				t.Fatal(fmt.Sprintf("unrecognized operation %q", c.Operation))
			}
			if (err == nil) != (c.Expected == "accept") {
				t.Fatalf("expected %s, got %v", c.Expected, err)
			}
		})
	}
	if count != 121 {
		t.Fatalf("applicable cases %d", count)
	}
}

func TestSelectionV3SpkiPinsYamlValidation(t *testing.T) {
	const (
		pinA = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		pinB = "sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
		now  = 1893456000
	)
	base := "app_id: app\nbase_url: https://updates.example.com\nsecurity_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: false\n"

	// Valid current + backup SPKI pins accepted on hardened and hardened-diversified.
	for _, profile := range []string{"hardened", "hardened-diversified"} {
		doc := fmt.Sprintf(
			"app_id: app\nbase_url: https://updates.example.com\nsecurity_profile: %s\nselection_protocol: 3\nsecurity_development_exceptions: false\nupdate_service_spki_pins: %s,%s\n",
			profile, pinA, pinB,
		)
		if _, err := checked(func() Object { return yamlObject([]byte(doc), now) }); err != nil {
			t.Fatalf("expected valid SPKI pins for %s to pass, got %v", profile, err)
		}
	}

	// Reject malformed, single, duplicate, quoted, nested, dev-exception, legacy, or non-v3 pins.
	rejects := []struct {
		name string
		doc  string
	}{
		{"single_pin", base + "update_service_spki_pins: " + pinA + "\n"},
		{"duplicate_pins", base + "update_service_spki_pins: " + pinA + "," + pinA + "\n"},
		{"non_canonical_b64", base + "update_service_spki_pins: " + pinA + ",sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"},
		{"quoted_scalar", base + "update_service_spki_pins: \"" + pinA + "," + pinB + "\"\n"},
		{"nested_field", base + "nested:\n  update_service_spki_pins: " + pinA + "," + pinB + "\n"},
		{"dev_exceptions_true", "app_id: app\nbase_url: https://updates.example.com\nsecurity_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: true\nupdate_service_spki_pins: " + pinA + "," + pinB + "\n"},
		{"legacy_profile", "app_id: app\nbase_url: https://updates.example.com\nsecurity_profile: legacy\nselection_protocol: 3\nsecurity_development_exceptions: false\nupdate_service_spki_pins: " + pinA + "," + pinB + "\n"},
		{"protocol_2", "app_id: app\nbase_url: https://updates.example.com\nsecurity_profile: hardened\nselection_protocol: 2\nsecurity_development_exceptions: false\nupdate_service_spki_pins: " + pinA + "," + pinB + "\n"},
		{"http_base_url", "app_id: app\nbase_url: http://updates.example.com\nsecurity_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: false\nupdate_service_spki_pins: " + pinA + "," + pinB + "\n"},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := checked(func() Object { return yamlObject([]byte(tc.doc), now) }); err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}
}
