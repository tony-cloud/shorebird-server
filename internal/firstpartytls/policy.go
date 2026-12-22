package firstpartytls

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var invalid = errors.New("invalid private TLS policy")

func ValidAt(cert *x509.Certificate, now time.Time) bool {
	return !now.Before(cert.NotBefore) && now.Before(cert.NotAfter)
}

func Root(value string, now time.Time) (*x509.Certificate, error) {
	if len(value) == 0 || len(value) > 10924 {
		return nil, invalid
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) == 0 || len(raw) > 8192 || base64.StdEncoding.EncodeToString(raw) != value {
		return nil, invalid
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil || !bytes.Equal(cert.Raw, raw) || cert.Version != 3 || !cert.BasicConstraintsValid || !cert.IsCA || !bytes.Equal(cert.RawSubject, cert.RawIssuer) || cert.MaxPathLen >= 0 || cert.MaxPathLenZero || !ValidAt(cert, now) {
		return nil, invalid
	}
	for _, ext := range cert.Extensions {
		switch ext.Id.String() {
		case "2.5.29.19":
		case "2.5.29.15":
			if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
				return nil, invalid
			}
		case "2.5.29.30", "2.5.29.37", "2.5.29.36", "2.5.29.33", "2.5.29.54":
			return nil, invalid
		default:
			if ext.Critical {
				return nil, invalid
			}
		}
	}
	if cert.CheckSignatureFrom(cert) != nil {
		return nil, invalid
	}
	return cert, nil
}

var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var numeric = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]*)$`)
var segment = regexp.MustCompile(`^[a-zA-Z0-9._~-]+$`)

func Base(raw string) (origin, prefix string, err error) {
	if !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, "%?#\\") {
		return "", "", invalid
	}
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || u.Host == "" || u.Opaque != "" {
		return "", "", invalid
	}
	host := u.Hostname()
	if ip, e := netip.ParseAddr(host); e == nil {
		host = ip.String()
		if ip.Is6() {
			host = "[" + host + "]"
		}
	} else {
		labels := strings.Split(host, ".")
		if len(host) > 253 || numeric.MatchString(labels[len(labels)-1]) {
			return "", "", invalid
		}
		for _, part := range labels {
			if !label.MatchString(part) {
				return "", "", invalid
			}
		}
	}
	if port := u.Port(); port != "" {
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 || n == 443 || strconv.FormatUint(n, 10) != port {
			return "", "", invalid
		}
		host += ":" + port
	}
	if host != u.Host {
		return "", "", invalid
	}
	prefix = strings.TrimSuffix(u.Path, "/")
	if prefix != "" {
		for _, s := range strings.Split(strings.TrimPrefix(prefix, "/"), "/") {
			if s == "." || s == ".." || !segment.MatchString(s) {
				return "", "", invalid
			}
		}
	}
	return "https://" + host, prefix, nil
}

const (
	spkiPinPrefix = "sha256/"
	minSpkiPins   = 2
	maxSpkiPins   = 8
	maxSpkiBytes  = 512
)

// ValidateSpkiPins validates an operator-configured comma-separated list of
// 2..8 unique canonical `sha256/<44-char-base64>` SPKI SHA-256 pins.
func ValidateSpkiPins(raw string) ([][32]byte, error) {
	if len(raw) == 0 || len(raw) > maxSpkiBytes {
		return nil, invalid
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] > 0x7e {
			return nil, invalid
		}
	}
	parts := strings.Split(raw, ",")
	if len(parts) < minSpkiPins || len(parts) > maxSpkiPins {
		return nil, invalid
	}
	seen := make(map[[32]byte]struct{}, len(parts))
	out := make([][32]byte, 0, len(parts))
	for _, part := range parts {
		if !strings.HasPrefix(part, spkiPinPrefix) {
			return nil, invalid
		}
		b64 := strings.TrimPrefix(part, spkiPinPrefix)
		if len(b64) != 44 {
			return nil, invalid
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(b64)
		if err != nil || len(decoded) != 32 || base64.StdEncoding.EncodeToString(decoded) != b64 {
			return nil, invalid
		}
		var digest [32]byte
		copy(digest[:], decoded)
		if _, dup := seen[digest]; dup {
			return nil, invalid
		}
		seen[digest] = struct{}{}
		out = append(out, digest)
	}
	return out, nil
}
