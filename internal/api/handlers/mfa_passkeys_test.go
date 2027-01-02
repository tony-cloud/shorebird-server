package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/shorebird-server/internal/models"
)

// Exercise the real parser and verifier with a test authenticator and an ephemeral ES256 key.
type testAuthenticator struct {
	key *ecdsa.PrivateKey
	id  []byte
}

func (a testAuthenticator) credential(t *testing.T, create bool, challenge, origin string, uv bool, count uint32) json.RawMessage {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	kind := "webauthn.get"
	flags := byte(1)
	if create {
		kind = "webauthn.create"
		flags |= 0x40
	}
	if uv {
		flags |= 4
	}
	client, err := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("localhost"))
	data := binary.BigEndian.AppendUint32(append(rp[:], flags), count)
	response := map[string]any{"clientDataJSON": encode(client)}
	if create {
		pub, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: a.key.X.FillBytes(make([]byte, 32)), -3: a.key.Y.FillBytes(make([]byte, 32))})
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, make([]byte, 16)...)
		data = binary.BigEndian.AppendUint16(data, uint16(len(a.id)))
		data = append(data, a.id...)
		data = append(data, pub...)
		att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})
		if err != nil {
			t.Fatal(err)
		}
		response["attestationObject"] = encode(att)
	} else {
		ch := sha256.Sum256(client)
		digest := sha256.Sum256(append(data, ch[:]...))
		signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		response["authenticatorData"] = encode(data)
		response["signature"] = encode(signature)
	}
	body, err := json.Marshal(map[string]any{"id": encode(a.id), "rawId": encode(a.id), "type": "public-key", "response": response, "clientExtensionResults": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestMFAPasskeyCeremonies(t *testing.T) {
	f := newAPIFixture(t)
	f.server = httptest.NewServer(NewRouter(f.auth, f.db, f.objects, nil, "http://localhost:8080", PatchDeliveryConfig{}))
	t.Cleanup(f.server.Close)
	console := identityLogin(t, f, "owner@example.test").Token
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := testAuthenticator{key: key, id: []byte("test-credential-id")}
	const origin = "http://localhost:8080"
	type options struct {
		Challenge string
		PublicKey struct {
			Challenge              string
			RP                     struct{ ID string }
			UserVerification       string
			AuthenticatorSelection struct{ UserVerification string }
		}
	}
	begin := identityDecode[options](t, identityRequest(t, f, "POST", mfaAccount+"/passkeys/begin", console, ownerPassword, 200))
	other := identityDecode[options](t, identityRequest(t, f, "POST", mfaAccount+"/passkeys/begin", console, ownerPassword, 200))
	if begin.PublicKey.RP.ID != "localhost" || begin.PublicKey.AuthenticatorSelection.UserVerification != "required" {
		t.Fatal("unexpected creation policy")
	}
	finish := mfaRequest{Challenge: begin.Challenge, Name: "Laptop"}
	finish.Credential = a.credential(t, true, begin.PublicKey.Challenge, origin, false, 1)
	mfaJSON(t, f, mfaAccount+"/passkeys/finish", console, finish, 400)
	finish.Credential = a.credential(t, true, begin.PublicKey.Challenge, "https://different.example", true, 1)
	mfaJSON(t, f, mfaAccount+"/passkeys/finish", console, finish, 400)
	finish.Credential = a.credential(t, true, begin.PublicKey.Challenge, origin, true, 1)
	result := mfaJSON(t, f, mfaAccount+"/passkeys/finish", console, finish, 200)
	if codes := identityDecode[map[string][]string](t, result)["recovery_codes"]; len(codes) != 10 {
		t.Fatal("first passkey did not create recovery codes")
	}
	mfaJSON(t, f, mfaAccount+"/passkeys/finish", console, finish, 400)
	stale := mfaRequest{Challenge: other.Challenge, Name: "Second setup", Credential: a.credential(t, true, other.PublicKey.Challenge, origin, true, 1)}
	mfaJSON(t, f, mfaAccount+"/passkeys/finish", console, stale, 409)
	status := identityRequest(t, f, "GET", mfaAccount, console, "", 200)
	if !strings.Contains(string(status), "Laptop") || strings.Contains(string(status), "credential") || strings.Contains(string(status), "publicKey") {
		t.Fatal("expected passkey metadata only")
	}
	id := mfaLogin(t, f, "passkey", "recovery")
	mfaJSON(t, f, "/auth/mfa/email/send", "", mfaRequest{Challenge: id}, 403)
	assertion := identityDecode[options](t, mfaJSON(t, f, "/auth/mfa/passkey/begin", "", mfaRequest{Challenge: id}, 200))
	if assertion.PublicKey.UserVerification != "required" {
		t.Fatal("missing required verification")
	}
	verify := mfaRequest{Challenge: id, Method: "passkey"}
	for _, tc := range []struct {
		origin string
		uv     bool
		count  uint32
		status int
	}{
		{"https://other.example", true, 2, 401}, {origin, false, 2, 401}, {origin, true, 1, 401}, {origin, true, 2, 200},
	} {
		verify.Credential = a.credential(t, false, assertion.PublicKey.Challenge, tc.origin, tc.uv, tc.count)
		res := mfaJSON(t, f, "/auth/mfa/verify", "", verify, tc.status)
		if tc.status == 200 {
			login := identityDecode[models.AuthTokenResponse](t, res)
			identityRequest(t, f, "GET", mfaAccount, login.Token, "", 200)
		}
	}
	mfaJSON(t, f, "/auth/mfa/verify", "", verify, 401)
	state, err := f.db.GetMFA(t.Context(), f.ownerID)
	if err != nil {
		t.Fatal(err)
	}
	keys := identityDecode[[]passkey](t, []byte(state.PasskeysJSON))
	if len(keys) != 1 || keys[0].Credential.Authenticator.SignCount != 2 {
		t.Fatal("passkey counter not advanced")
	}
	mfaJSON(t, f, mfaAccount+"/passkeys/remove", console, mfaRequest{CurrentPassword: "test-password", ID: keys[0].id()}, 200)
	identityLogin(t, f, "owner@example.test")
}

func TestMFAOriginPolicy(t *testing.T) {
	for _, base := range []string{"", "http://example.test", "https://name@domain.test", "https://127.0.0.1:8443", "https://domain.test?bad"} {
		if (&AuthHandler{BaseURL: base}).relyingParty() != nil {
			t.Errorf("unexpected origin accepted %s", base)
		}
	}
	if rp := (&AuthHandler{BaseURL: "https://Update.Example.test:443/"}).relyingParty(); rp == nil || rp.Config.RPID != "update.example.test" || rp.Config.RPOrigins[0] != "https://update.example.test" {
		t.Fatal("invalid configured origin")
	}
}
