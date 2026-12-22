package v3

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzParseWire(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte(`{}`),
		[]byte(`{"a":1,"b":"ok"}`),
		[]byte(`{"a":1,"a":2}`),
		[]byte(`{"b":1,"a":2}`),
		[]byte(strings.Repeat("[", 32) + strings.Repeat("]", 32)),
		[]byte(`{"x":"\u0000"}`),
		[]byte(`null`),
		[]byte(`{"x":1} trailing`),
		{0xff, 0xfe, 0x00},
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		// Non-canonical mode must never panic outside Error refusals.
		val, err := checked(func() any { return parse(raw, Control, false) })
		if err == nil {
			// Canonical re-encoding of an accepted value must always re-parse canonically.
			canon := Canonical(val)
			if _, err2 := checked(func() any { return parse(canon, Control, true) }); err2 != nil {
				t.Fatalf("re-parsed canonical bytes rejected: %v (canon=%q)", err2, canon)
			}
		}

		// Canonical mode must only accept exact canonical byte sequences.
		valCanon, errCanon := checked(func() any { return parse(raw, Control, true) })
		if errCanon == nil {
			if !bytes.Equal(Canonical(valCanon), raw) {
				t.Fatalf("canonical parser accepted non-canonical input %q", raw)
			}
		}
	})
}

func FuzzYamlObject(f *testing.F) {
	now := int64(1893456000)
	for _, seed := range [][]byte{
		[]byte("app_id: 11111111-1111-4111-8111-111111111111\n"),
		[]byte("app_id: a\napp_id: b\n"),
		[]byte("a: &x [1]\nb: *x\n"),
		[]byte("update_service_spki_pins: sha256/bad\n"),
		[]byte("update_service_ca_der: not-base64\n"),
		[]byte("shorebird_build_manifest: v2.a.b.c\n"),
		[]byte("app_id: a\n---\napp_id: b\n"),
		{0xff, 0xfe, 0x01, 0x02},
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		obj, err := checked(func() Object { return yamlObject(raw, now) })
		if err != nil {
			return
		}
		if _, hasManifest := obj["shorebird_build_manifest"]; hasManifest {
			t.Fatalf("yamlObject admitted nested shorebird_build_manifest key")
		}
	})
}
