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

	// Invalid cases: empty, single pin, duplicates, >8 pins, bad prefix, non-canonical base64.
	nine := append(eight, makePin(9))
	badCases := []string{
		"",
		p1,
		p1 + "," + p1,
		strings.Join(nine, ","),
		"sha1/" + strings.TrimPrefix(p1, "sha256/") + "," + p2,
		"sha256/short," + p2,
		p1 + ", " + p3,
	}
	for _, tc := range badCases {
		if _, err := ValidateSpkiPins(tc); err == nil {
			t.Errorf("expected error for invalid pin set %q", tc)
		}
	}
}
