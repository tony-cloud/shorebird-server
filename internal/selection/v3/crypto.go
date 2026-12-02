package v3

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"math/big"

	"filippo.io/edwards25519"
)

var invEight = func() *edwards25519.Scalar {
	var raw [32]byte
	raw[0] = 8
	s, _ := new(edwards25519.Scalar).SetCanonicalBytes(raw[:])
	return new(edwards25519.Scalar).Invert(s)
}()

func strictPoint(raw []byte) bool {
	p, e := new(edwards25519.Point).SetBytes(raw)
	if e != nil || !bytes.Equal(p.Bytes(), raw) || p.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return false
	}
	// Removing torsion and multiplying by 8 inverse preserves precisely the prime-order subgroup.
	q := new(edwards25519.Point).MultByCofactor(p)
	return q.ScalarMult(invEight, q).Equal(p) == 1
}
func signatureOK(pub, msg, sig []byte) bool {
	return len(sig) == 64 && strictPoint(pub) && strictPoint(sig[:32]) && ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}
func point(text string) (*ecdsa.PublicKey, string) {
	raw := unbase(text, 65, 65, base64.StdEncoding)
	x, y := elliptic.Unmarshal(elliptic.P256(), raw)
	require(x != nil && y != nil, "challenge_invalid")
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, "p256-sha256:" + Hash(raw)
}
func PointID(text string) (string, error) {
	return checked(func() string { _, id := point(text); return id })
}
func VerifyProof(redemption, issued Object, public string, now int64, consumed bool) error {
	_, e := checked(func() bool {
		wireShape("redemption-request", redemption)
		semantics("redemption-request", redemption)
		c := redemption["challenge"].(Object)
		require(eq(c, issued) && !consumed && now < number(c["expires_at"]) && number(c["expires_at"]) <= now+60, "challenge_invalid")
		key, id := point(public)
		require(id == c["installation_key_id"], "challenge_invalid")
		raw := unbase(redemption["proof"].(string), 64, 64, base64.StdEncoding)
		r, s := new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])
		half := new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)
		require(s.Sign() > 0 && s.Cmp(half) <= 0 && r.Sign() > 0 && r.Cmp(key.Params().N) < 0, "challenge_invalid")
		digest := sha256.Sum256(append([]byte("open-shorebird.install-proof.v3:"), Canonical(c)...))
		require(ecdsa.Verify(key, digest[:], r, s), "challenge_invalid")
		return true
	})
	return e
}
func DeliveryAAD(g, statement Object, nonce string) []byte {
	d := g["descriptor"].(Object)
	v := pick(g, "target_id", "installation_key_id", "generation", "statement_sha256")
	v["client_id_hash"] = d["scope"].(Object)["client_id_hash"]
	v["epoch"] = d["epoch"]
	v["grant_sha256"] = GrantDigest(g)
	v["transport_sha256"] = statement["transport"].(Object)["sha256"]
	v["delivery_nonce"] = nonce
	return append([]byte("open-shorebird.native-delivery.v3:"), Canonical(v)...)
}
func DeriveNative(master, aad []byte) (key, nonce, id []byte) {
	derive := func(domain string) []byte {
		h := hmac.New(sha256.New, master)
		h.Write([]byte(domain + "\x00"))
		h.Write(aad)
		return h.Sum(nil)
	}
	return derive("key"), derive("nonce")[:12], derive("key-id")[:12]
}

type Signed struct {
	Kind       string
	Raw        []byte
	Payload    Object
	Digest     string
	Signatures map[string][]byte
}

func (s *Signed) Message() []byte {
	return []byte("open-shorebird." + s.Kind + "-signature.v3:" + s.Digest)
}
func readSigs(doc Object) map[string][]byte {
	m := map[string][]byte{}
	for _, s := range objects(doc["signatures"]) {
		id := s["key_id"].(string)
		_, ok := m[id]
		require(!ok, "malformed")
		m[id] = unbase(s["signature"].(string), 64, 64, base64.StdEncoding)
	}
	return m
}
func openSigned(kind string, doc Object) *Signed {
	wireShape(kind+"-envelope", doc)
	max := TrustLimit
	if kind == "patch-artifact" {
		max = Device
	}
	raw := unbase(doc["payload"].(string), max, -1, base64.StdEncoding)
	v := parse(raw, max, true)
	wireShape(kind, v)
	o := v.(Object)
	semantics(kind, o)
	sigs := readSigs(doc)
	keys := ids(objects(doc["signatures"]), "key_id")
	require(sortedUnique(keys), "malformed")
	require(kind == "update-delegation" || keys[0] == o["signer_key_id"], "signer_role")
	return &Signed{kind, raw, o, Hash(raw), sigs}
}
