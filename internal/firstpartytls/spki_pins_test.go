package firstpartytls

import (
	"encoding/base64"
	"strings"
	"testing"
)

func makePin(b byte) string {
	buf := make([]byte, 32)
	for i := range buf {
		buf[i] = b
	}
	return "sha256/" + base64.StdEncoding.EncodeToString(buf)
}

func TestValidateSpkiPins(t *testing.T) {
	p1 := makePin(0x11)
	p2 := makePin(0x22)
	p3 := makePin(0x33)

	digests, err := ValidateSpkiPins(p1 + "," + p2)
	if err != nil {
		t.Fatalf("expected valid 2-pin set, got error: %v", err)
	}
	if len(digests) != 2 || digests[0][0] != 0x11 || digests[1][0] != 0x22 {
		t.Fatalf("unexpected decoded digests: %x", digests)
	}

	// Up to 8 unique pins allowed.
	var eight []string
	for i := byte(1); i <= 8; i++ {
		eight = append(eight, makePin(i))
	}
	if _, err := ValidateSpkiPins(strings.Join(eight, ",")); err != nil {
		t.Fatalf("expected valid 8-pin set, got: %v", err)
	}

	// Invalid cases: empty, single pin, duplicates, >8 pins, >512 bytes,
	// bad prefix, non-canonical base64 padding, URL-safe base64, control chars/whitespace.
	nine := append(append([]string(nil), eight...), makePin(9))
	ten := append(append([]string(nil), nine...), makePin(10)) // 10*51 + 9 = 519 bytes > 512
	zeroBuf := make([]byte, 32)
	canonicalZero := base64.StdEncoding.EncodeToString(zeroBuf) // 43 'A's + '='
	nonCanonicalPad := "sha256/" + canonicalZero[:42] + "B="    // sets trailing unused padding bit
	missingPad := "sha256/" + canonicalZero[:43]
	urlSafeBuf := make([]byte, 32)
	for i := range urlSafeBuf {
		urlSafeBuf[i] = 0xff // StdEncoding uses '+' and '/', RawURL/URLEncoding uses '-' and '_'
	}
	urlSafePin := "sha256/" + base64.URLEncoding.EncodeToString(urlSafeBuf)
	oversizeTwo := p1 + "," + p2 + strings.Repeat("A", maxSpkiBytes+1-len(p1)-1-len(p2))
	dupInEight := append(append([]string(nil), eight[:7]...), eight[0])

	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"single_pin", p1},
		{"duplicate_pair", p1 + "," + p1},
		{"duplicate_in_eight", strings.Join(dupInEight, ",")},
		{"nine_pins", strings.Join(nine, ",")},
		{"ten_pins_over_512_bytes", strings.Join(ten, ",")},
		{"oversize_scalar_513_bytes", oversizeTwo},
		{"wrong_scheme", "sha1/" + strings.TrimPrefix(p1, "sha256/") + "," + p2},
		{"short_digest", "sha256/short," + p2},
		{"space_after_comma", p1 + ", " + p3},
		{"leading_space", " " + p1 + "," + p2},
		{"trailing_space", p1 + "," + p2 + " "},
		{"trailing_comma", p1 + "," + p2 + ","},
		{"leading_comma", "," + p1 + "," + p2},
		{"double_comma", p1 + ",," + p2},
		{"non_canonical_b64_padding", nonCanonicalPad + "," + p2},
		{"missing_b64_padding", missingPad + "," + p2},
		{"url_safe_b64", urlSafePin + "," + p2},
		{"crlf", p1 + "," + p2 + "\r\n"},
		{"lf", p1 + "," + p2 + "\n"},
		{"tab", p1 + ",\t" + p2},
		{"nul_byte", p1 + "," + p2 + "\x00"},
		{"non_ascii", p1 + "," + p2 + "\x80"},
	}
	for _, tc := range badCases {
		if _, err := ValidateSpkiPins(tc.raw); err == nil {
			t.Errorf("case %s: expected error for invalid pin set %q", tc.name, tc.raw)
		}
	}
}
