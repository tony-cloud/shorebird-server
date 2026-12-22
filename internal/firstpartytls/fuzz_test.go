package firstpartytls

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func FuzzValidateSpkiPins(f *testing.F) {
	pinA := "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	b := make([]byte, 32)
	b[0] = 1
	pinB := "sha256/" + base64.StdEncoding.EncodeToString(b)

	seeds := []string{
		"",
		pinA,
		pinA + "," + pinB,
		pinA + "," + pinA,
		"sha256/invalid,sha256/also-invalid",
		pinA + ", " + pinB,
		pinA + "," + pinB + "\n",
		strings.Repeat(pinA+",", 9) + pinB,
		"md5/AAAA,sha256/BBBB",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		pins, err := ValidateSpkiPins(raw)
		if err != nil {
			return
		}
		if len(pins) < minSpkiPins || len(pins) > maxSpkiPins {
			t.Fatalf("accepted out-of-range pin count %d for %q", len(pins), raw)
		}
		seen := make(map[[32]byte]struct{}, len(pins))
		reencoded := make([]string, len(pins))
		for i, p := range pins {
			if _, dup := seen[p]; dup {
				t.Fatalf("accepted duplicate pin in %q", raw)
			}
			seen[p] = struct{}{}
			reencoded[i] = spkiPinPrefix + base64.StdEncoding.EncodeToString(p[:])
		}
		if strings.Join(reencoded, ",") != raw {
			t.Fatalf("accepted non-canonical pin string: got %q, canonical %q", raw, strings.Join(reencoded, ","))
		}
	})
}

func FuzzBase(f *testing.F) {
	for _, s := range []string{
		"",
		"https://updates.example.com",
		"https://updates.example.com:8443/api/v1",
		"http://updates.example.com",
		"https://user:pass@updates.example.com",
		"https://updates.example.com:443/api",
		"https://updates.example.com/a/../b",
		"https://[::1]:8443/prefix",
		"https://127.0.0.1:08443",
		"https://updates.example.com?q=1",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		origin, prefix, err := Base(raw)
		if err != nil {
			return
		}
		if !strings.HasPrefix(origin, "https://") {
			t.Fatalf("non-https origin accepted: %q from %q", origin, raw)
		}
		if strings.ContainsAny(origin+prefix, "%?#\\") {
			t.Fatalf("forbidden characters accepted in origin=%q prefix=%q", origin, prefix)
		}
	})
}

func FuzzRoot(f *testing.F) {
	for _, s := range []string{
		"",
		"not-base64!!!",
		base64.StdEncoding.EncodeToString([]byte{0x30, 0x00}),
		strings.Repeat("A", 12000),
	} {
		f.Add(s)
	}
	now := time.Unix(1893456000, 0).UTC()
	f.Fuzz(func(t *testing.T, raw string) {
		cert, err := Root(raw, now)
		if err != nil {
			return
		}
		if cert == nil || !cert.IsCA || cert.Version != 3 {
			t.Fatalf("invalid CA certificate admitted")
		}
	})
}
