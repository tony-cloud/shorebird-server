package v3

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/klauspost/compress/zstd"
)

var corpusDir = filepath.Join("..", "..", "..", "testdata", "selection-v3")

func fixture(name string) []byte { return must(os.ReadFile(filepath.Join(corpusDir, name))) }
func fixtureValue(name any) any {
	if name == nil {
		return nil
	}
	return parse(fixture(name.(string)), Admission, false)
}
func fixtureObject(name any) Object {
	if name == nil {
		return nil
	}
	return fixtureValue(name).(Object)
}
func fixtureOptions(v Object) VerifyOptions {
	opt := VerifyOptions{development: v["production"] != true, Floor: 1}
	if n := v["now"]; n != nil {
		opt.Now = number(n)
	}
	if pin := v["pin"]; pin != nil {
		opt.Pin = fixture(pin.(string))
	}
	return opt
}
func fixtureAuthority(v Object, opt VerifyOptions) *Authority {
	return must(VerifyAuthority(fixtureObject(v["delegation"]), fixtureObject(v["trust"]), opt))
}
func fixtureRestore(compressed, base []byte) []byte {
	z := must(zstd.NewReader(nil, zstd.WithDecoderMaxMemory(1<<20)))
	defer z.Close()
	raw := must(z.DecodeAll(compressed, nil))
	require(bytes.HasPrefix(raw, []byte{223, 177, 0, 0, 0, 16, 0, 0}), "artifact_unapproved")
	r := bytes.NewReader(raw[8:])
	n := must(binary.ReadUvarint(r))
	require(n <= uint64(len(base)) && n <= uint64(r.Len()), "artifact_unapproved")
	out := make([]byte, n)
	r.Read(out)
	for i := range out {
		out[i] += base[i]
	}
	n = must(binary.ReadUvarint(r))
	require(n <= uint64(r.Len()), "artifact_unapproved")
	tail := make([]byte, n)
	r.Read(tail)
	require(must(binary.ReadUvarint(r)) == 0 && r.Len() == 0, "artifact_unapproved")
	return append(out, tail...)
}
func fixtureCase(operation string, v Object) string {
	doc := func(k string) Object { return fixtureObject(v[k]) }
	raw := func(k string) []byte { return fixture(v[k].(string)) }
	opt := fixtureOptions(v)
	if prior, ok := v["previous"].(Object); ok {
		old := opt
		old.development = true
		opt.Previous = fixtureAuthority(prior, old)
	}
	var a *Authority
	if operation == "authority" {
		for _, path := range words(v["observed"]) {
			opt.Observed = append(opt.Observed, verifyTrust(fixtureObject(path), opt.Pin, 1, false))
		}
		opt.Live = v["live"] == true
	}
	if v["delegation"] != nil {
		a = fixtureAuthority(v, opt)
	}
	limit := int64(NativeDefault)
	if n := v["native_limit"]; n != nil {
		limit = number(n)
	}
	switch operation {
	case "authority":
		if r := doc("expected_release"); r != nil {
			require(eq(r, a.Payload["release"]), "scope_mismatch")
		}
	case "body":
		kind := v["kind"].(string)
		lim := Control
		switch kind {
		case "authority-put":
			lim = Admission
		case "authority-request", "check-request", "challenge-request", "challenge-response", "redemption-request", "enrollment-response", "key-response":
			lim = Device
		}
		must(Parse(kind, raw("body"), lim))
	case "package", "build-eligibility":
		p := must(VerifyPackage(raw("yaml"), doc("release"), doc("target"), opt))
		if operation == "build-eligibility" {
			opt.Observed = []*Trust{p.Trust}
			a = fixtureAuthority(v, opt)
			require(!a.Revoked[p.Manifest["signer_key_id"].(string)], "signer_revoked")
		}
	case "statement":
		must(VerifyStatement(doc("statement"), a, opt.Now, limit, false, true))
	case "selection":
		r := must(Parse("check-request", raw("request"), Device))
		now := opt.Now
		if v["floor"] != nil {
			now = max(now, number(v["floor"]))
		}
		return must(VerifySelection(doc("selection"), doc("statement"), a, r["request"].(Object), now, limit, v["online"] != false))
	case "proof", "redemption-model":
		err := VerifyProof(doc("redemption"), doc("challenge"), fixtureValue(v["public"]).(string), opt.Now, v["consumed"] == true)
		if err != nil {
			panic(err)
		}
		if operation == "redemption-model" {
			curr := v["current_entitlement"].(Object)
			require(curr["allowed"] == true && eq(curr, v["issued_entitlement"]), "entitlement_denied")
		}
	case "registration":
		r := must(Parse("authority-put", raw("request"), Admission))
		release := fixtureObject("package/release.json")
		for _, p := range objects(r["packages"]) {
			for _, name := range []string{"native", "sibling", "interpreter", IOSAOTLink} {
				t := fixtureObject("package/target-" + name + ".json")
				if TargetID(release, t) == p["target_id"] {
					proof := must(VerifyPackage(unbase(p["compiled_yaml"].(string), 80<<10, -1, base64.StdEncoding), release, t, opt))
					opt.Observed = append(opt.Observed, proof.Trust)
				}
			}
		}
		a := must(VerifyAuthority(r["delegation"].(Object), r["trust"].(Object), opt))
		verified, draft := map[string]bool{}, map[string]bool{}
		for _, id := range words(v["package_ids"]) {
			verified[id] = true
		}
		for _, p := range words(v["draft"]) {
			draft[p] = true
		}
		assoc := map[string]Object{}
		if m, ok := v["associations"].(Object); ok {
			for k, x := range m {
				assoc[k] = x.(Object)
			}
		}
		return must(Registration(a, r, opt.Previous, verified, draft, assoc))
	case "editor-authority":
		r := must(Parse("authority-editor-response", raw("response"), Control))
		a := must(VerifyAuthority(r["delegation"].(Object), r["trust"].(Object), opt))
		items := objects(r["targets"])
		targets := objects(a.Payload["targets"])
		require(len(items) == len(targets), "scope_mismatch")
		for i, t := range targets {
			require(items[i]["target_id"] == TargetID(a.Payload["release"].(Object), t) && (items[i]["supplement_artifact_id"] == nil) == (t["supplement"] == nil), "scope_mismatch")
		}
	case "statement-identity":
		require(openSigned("patch-artifact", doc("stored")).Digest == openSigned("patch-artifact", doc("incoming")).Digest, "artifact_unapproved")
	case "counter-scope":
		g := openSigned("online-selection", doc("selection")).Payload["grant"].(Object)
		p := Object{"generation": g["generation"], "delegation_sha256": g["delegation_sha256"], "epoch": "0", "grant_sha256": nil}
		for _, item := range objects(fixtureValue(v["floor_fixture"])) {
			if item["target_id"] == g["target_id"] && item["client_id_hash"] == g["descriptor"].(Object)["scope"].(Object)["client_id_hash"] {
				p = item["prior"].(Object)
			}
		}
		return must(Epoch(g, p))
	case "challenge-context":
		r := must(Parse("challenge-request", raw("request"), Device))
		c := must(Parse("challenge-response", raw("response"), Device))["challenge"].(Object)
		for k, f := range r {
			require(k == "version" || c[k] == f, "challenge_invalid")
		}
		require(c["audience"] == v["audience"] && c["binding_revision"] == v["binding_revision"] && opt.Now < number(c["expires_at"]) && number(c["expires_at"]) <= opt.Now+60, "challenge_invalid")
	case "redemption-response":
		c := doc("challenge")
		kind := "enrollment-response"
		names := []string{"binding_revision", "installation_key_id"}
		if c["action"] != "enroll" {
			kind = "key-response"
			names = []string{"installation_key_id", "generation", "epoch", "grant_sha256", "requested_key_id"}
		}
		r := must(Parse(kind, raw("response"), Device))
		require(eq(pick(c, names...), pick(r, names...)) && (kind == "enrollment-response" || r["statement_sha256"] == v["statement_sha256"]), "challenge_invalid")
	case "cas":
		revision, _ := v["revision"].(string)
		if err := CheckCAS(doc("request"), v["current"].(Object), revision); err != nil {
			panic(err)
		}
	case "idempotency":
		require(eq(doc("stored"), doc("inbound")), "selection_conflict")
		require(doc("receipt")["generation"] == doc("stored")["expected_generation"], "selection_conflict")
		return "historical-receipt"
	case "native-delivery", "interpreter-envelope", "interpreter-transport":
		p := openSigned("patch-artifact", doc("statement")).Payload
		artifact := raw("artifact")
		if operation != "native-delivery" {
			if err := CheckInterpreter(artifact, p); err != nil {
				panic(err)
			}
			if operation == "interpreter-envelope" {
				break
			}
		}
		transport := raw("transport")
		check := func(raw []byte, b Object) {
			require(int64(len(raw)) == number(b["size"]) && Hash(raw) == b["sha256"], "artifact_unapproved")
		}
		check(transport, p["transport"].(Object))
		var base []byte
		if operation == "native-delivery" {
			base = raw("base")
			if p["runtime_profile"] == IOSAOTLink {
				require(Hash(base) == p["base_artifact_hash"], "artifact_unapproved")
			}
			s := openSigned("online-selection", doc("selection")).Payload
			del := s["delivery"].(Object)
			enc := del["encryption"].(Object)
			aad := DeliveryAAD(s["grant"].(Object), p, enc["delivery_nonce"].(string))
			master := sha256.Sum256([]byte("public native delivery fixture master"))
			key, nonce, id := DeriveNative(master[:], aad)
			require(base64.RawURLEncoding.EncodeToString(id) == enc["key_id"] && base64.RawURLEncoding.EncodeToString(nonce) == enc["nonce"] && base64.RawURLEncoding.EncodeToString(aad) == enc["aad"], "artifact_unapproved")
			wire := raw("wire")
			check(wire, del["wire"].(Object))
			gcm := must(cipher.NewGCM(must(aes.NewCipher(key))))
			plain, e := gcm.Open(nil, nonce, wire, aad)
			require(e == nil && bytes.Equal(plain, transport), "artifact_unapproved")
		}
		rebuilt := fixtureRestore(transport, base)
		check(rebuilt, p["artifact"].(Object))
		require(bytes.Equal(rebuilt, artifact), "artifact_unapproved")
	default:
		panic("unknown fixture operation " + operation)
	}
	return "accept"
}
func TestFrozenCorpus(t *testing.T) {
	var m struct {
		Files map[string]struct{ SHA256, Size string }
		Cases []struct {
			ID, Operation, Expected string
			Inputs                  Object
		}
	}
	d := json.NewDecoder(bytes.NewReader(fixture("manifest.json")))
	d.UseNumber()
	if e := d.Decode(&m); e != nil {
		t.Fatal(e)
	}
	for name, f := range m.Files {
		b := fixture(name)
		if f.SHA256 != Hash(b) || f.Size != decimal(int64(len(b))) {
			t.Fatal(name)
		}
	}
	entries := []string{}
	filepath.WalkDir(corpusDir, func(p string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			name, _ := filepath.Rel(corpusDir, p)
			entries = append(entries, filepath.ToSlash(name))
		}
		return err
	})
	if len(entries) != len(m.Files)+1 || !slices.Contains(entries, "manifest.json") {
		t.Fatal("unexpected corpus contents")
	}
	for _, c := range m.Cases {
		t.Run(c.ID, func(t *testing.T) {
			out, e := checked(func() string { return fixtureCase(c.Operation, c.Inputs) })
			if e != nil {
				out = e.Error()
			}
			if out != c.Expected {
				t.Fatalf("got %s, want %s", out, c.Expected)
			}
		})
	}
}
