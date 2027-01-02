package handlers

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/shorebird-server/internal/db"
)

type passkey struct {
	Name       string              `json:"name"`
	Credential webauthn.Credential `json:"credential"`
}

func (p passkey) id() string { return base64.RawURLEncoding.EncodeToString(p.Credential.ID) }

type passkeyUser struct {
	user *db.UserRow
	keys []passkey
}

func (u passkeyUser) WebAuthnID() []byte          { return []byte(strconv.Itoa(u.user.ID)) }
func (u passkeyUser) WebAuthnName() string        { return u.user.Email }
func (u passkeyUser) WebAuthnDisplayName() string { return u.user.Email }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential {
	creds := make([]webauthn.Credential, len(u.keys))
	for i, p := range u.keys {
		creds[i] = p.Credential
	}
	return creds
}

// The relying party comes from SERVER_BASE_URL. Request headers cannot expand its trusted origins.
func (h *AuthHandler) relyingParty() *webauthn.WebAuthn {
	u, err := url.Parse(h.BaseURL)
	if err != nil || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "localhost")) {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	if protocol.ValidateRPID(host) != nil {
		return nil
	}
	origin := u.Scheme + "://" + strings.ToLower(u.Host)
	if u.Scheme == "https" && u.Port() == "443" || u.Scheme == "http" && u.Port() == "80" {
		origin = u.Scheme + "://" + host
	}
	rp, err := webauthn.New(&webauthn.Config{
		RPID: host, RPDisplayName: "Shorebird", RPOrigins: []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired, ResidentKey: protocol.ResidentKeyRequirementPreferred},
	})
	if err != nil {
		return nil
	}
	return rp
}

func (u passkeyUser) register(rp *webauthn.WebAuthn, session *webauthn.SessionData, raw json.RawMessage) *webauthn.Credential {
	if rp == nil || session == nil {
		return nil
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return nil
	}
	credential, err := rp.CreateCredential(u, *session, parsed)
	if err != nil {
		return nil
	}
	for _, key := range u.keys {
		if bytes.Equal(key.Credential.ID, credential.ID) {
			return nil
		}
	}
	return credential
}

func (u passkeyUser) verify(rp *webauthn.WebAuthn, session *webauthn.SessionData, raw json.RawMessage) bool {
	if rp == nil || session == nil {
		return false
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return false
	}
	credential, err := rp.ValidateLogin(u, *session, parsed)
	if err != nil || credential.Authenticator.CloneWarning {
		return false
	}
	for i, key := range u.keys {
		if bytes.Equal(key.Credential.ID, credential.ID) {
			u.keys[i].Credential = *credential
			return true
		}
	}
	return false
}
