package v3

import (
	"strconv"
	"testing"
)

func TestInterpreterEnvelopeShape(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(Object, Object, Object)
	}{
		{"missing payload kind", func(v, m, e Object) { delete(v, "payload_kind") }},
		{"binary diff", func(v, m, e Object) { v["payload_kind"] = "binary-diff-v1" }},
		{"short nonce", func(v, m, e Object) { e["nonce_base64"] = "YQ==" }},
		{"invalid tag", func(v, m, e Object) { e["tag_base64"] = "??" }},
		{"invalid payload", func(v, m, e Object) { v["encrypted_payload_base64"] = "??" }},
		{"empty snapshot", func(v, m, e Object) { v["encrypted_payload_base64"] = "" }},
		{"wrong AAD digest", func(v, m, e Object) { e["aad_sha256"] = Hash(nil) }},
		{"mismatched snapshot digest", func(v, m, e Object) { v["payload_sha256"] = Hash(nil) }},
		{"missing sdk hash", func(v, m, e Object) { delete(m, "sdk_hash") }},
		{"null optional metadata", func(v, m, e Object) { m["bytecode_profile_id"] = nil }},
		{"misplaced header", func(v, m, e Object) { m["key_id"] = e["key_id"] }},
		{"unexpected encryption field", func(v, m, e Object) { e["iv"] = e["nonce_base64"] }},
		{"wrong reconstructed size", func(v, m, e Object) { v["reconstructed_size"] = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := fixtureObject("content/interpreter-artifact.json")
			p := openSigned("patch-artifact", fixtureObject("certificates/artifact-interpreter.json")).Payload
			tc.change(v, v["metadata"].(Object), v["encryption"].(Object))
			raw := Canonical(v)
			p["artifact"] = Object{"sha256": Hash(raw), "size": strconv.Itoa(len(raw))}
			if err := CheckInterpreter(raw, p); err == nil {
				t.Fatal("accepted malformed encrypted envelope")
			}
		})
	}
}
