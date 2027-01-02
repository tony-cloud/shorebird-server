package handlers

import (
	"fmt"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
	"github.com/shorebird-server/internal/email/mailtest"
	"github.com/shorebird-server/internal/models"
)

const (
	changeBegin   = "/api/v1/users/me/email/begin"
	changeFinish  = "/api/v1/users/me/email/finish"
	changeRequest = `{"email":" New@Example.test ","current_password":"test-password"}`
)

func mailboxCode(t *testing.T, mail *mailtest.Server, destination string) string {
	t.Helper()
	select {
	case msg := <-mail.Messages:
		match := regexp.MustCompile(`code is ([0-9]{6})`).FindStringSubmatch(msg)
		if !strings.Contains(msg, "To: "+destination+"\n") || len(match) != 2 {
			t.Fatal("expected a verification code at the confirmed destination")
		}
		return match[1]
	case <-time.After(3 * time.Second):
		t.Fatal("no verification code")
	}
	return ""
}

func beginTestChange(t *testing.T, f *apiFixture, mail *mailtest.Server, token string) map[string]string {
	t.Helper()
	result := identityDecode[map[string]string](t, identityRequest(t, f, "POST", changeBegin, token, changeRequest, 200))
	if len(result) != 2 || result["challenge"] == "" || result["email"] != "new@example.test" {
		t.Fatal("expected an opaque challenge and the normalized destination")
	}
	code := mailboxCode(t, mail, result["email"])
	return map[string]string{"challenge": result["challenge"], "code": code}
}

func TestChangeEmailPreservesIdentityAfterAddressReuse(t *testing.T) {
	f, mail := mfaFixture(t)
	ctx := t.Context()
	const old = "owner@example.test"
	const next = "new@example.test"
	console := identityLogin(t, f, old)
	other := identityLogin(t, f, old)
	cli := identityCLI(t, f, cliFormCode(t, f, old))
	stale := cliFormCode(t, f, old)
	issuer := mockSSO(t, f, `{"id":"linked","email":"owner@example.test","email_verified":true}`)
	followSSO(t, f, "", 200).Body.Close()
	identityRequest(t, f, "POST", "/auth/password-reset/request", "", `{"email":"owner@example.test"}`, 200)
	reset := mfaMessage(t, mail, `password-reset\?token=([a-zA-Z0-9_-]+)`)
	if err := f.db.CreateEmailToken(ctx, f.ownerID, old, hashToken("old-verify"), "email_verification", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	enroll := identityDecode[map[string]string](t, identityRequest(t, f, "POST", mfaAccount+"/email/begin", console.Token, ownerPassword, 200))
	if enroll["email"] != old {
		t.Fatal("MFA enrollment did not identify the verified mailbox")
	}
	enrollCode := mailboxCode(t, mail, old)
	change := beginTestChange(t, f, mail, console.Token)
	identityRequest(t, f, "POST", changeBegin, console.Token, changeRequest, 429)
	mfaJSON(t, f, changeFinish, other.Token, change, 400)
	mfaJSON(t, f, mfaAccount+"/email/finish", console.Token, change, 400)
	mfaJSON(t, f, "/auth/mfa/verify", "", change, 401)
	mfaJSON(t, f, changeFinish, console.Token, map[string]string{"challenge": change["challenge"], "code": "wrong"}, 400)
	if user, err := f.db.GetUserByID(ctx, f.ownerID); err != nil || user.Email != old || !user.EmailVerified || len(mail.Messages) != 0 {
		t.Fatal("address or notifications changed before confirmation")
	}
	res := identityDecode[map[string]string](t, mfaJSON(t, f, changeFinish, console.Token, change, 200))
	if res["email"] != next || len(res) != 1 {
		t.Fatal("missing confirmed email")
	}
	mfaJSON(t, f, changeFinish, console.Token, change, 400)
	select {
	case notice := <-mail.Messages:
		if !strings.Contains(notice, "To: "+old+"\n") || strings.Contains(notice, next) || strings.Contains(notice, change["code"]) {
			t.Fatal("incorrect old mailbox notification")
		}
	default:
		t.Fatal("old address not notified")
	}
	mfaJSON(t, f, mfaAccount+"/email/finish", console.Token, map[string]string{"challenge": enroll["challenge"], "code": enrollCode}, 409)
	identityRequest(t, f, "POST", mfaAccount+"/email/begin", console.Token, `{"email":"owner@example.test","current_password":"test-password"}`, 409)
	identityRequest(t, f, "POST", "/auth/token", "", ownerLogin, 401)
	identityLogin(t, f, next)
	newID, err := f.db.CreateUser(ctx, old, "Other person", "unused")
	if err != nil || newID == f.ownerID || f.db.MarkUserEmailVerified(ctx, newID) != nil {
		t.Fatal("could not reassign old address")
	}
	identityRequest(t, f, "POST", "/auth/token", "", "grant_type=authorization_code&code="+stale, 400)
	mfaJSON(t, f, "/auth/password-reset", "", map[string]string{"token": reset, "password": "different"}, 400)
	identityRequest(t, f, "POST", "/auth/email/confirm", "", `{"token":"old-verify"}`, 400)
	if id, err := f.db.GetSSOUserID(ctx, issuer, "linked"); err != nil || id != f.ownerID {
		t.Fatal("SSO identity changed")
	}
	resSSO := followSSO(t, f, cliCallback, 302)
	resSSO.Body.Close()
	location, err := resSSO.Location()
	if err != nil {
		t.Fatal(err)
	}
	sso := identityCLI(t, f, location.Query().Get("code"))
	refreshed := identityDecode[models.AuthTokenResponse](t, identityRequest(t, f, "POST", "/auth/refresh", "", refreshJSON(console.RefreshToken), 200))
	if refreshed.Email != next {
		t.Fatal("refresh retained the former address")
	}
	settings := identityDecode[struct{ Email string }](t, identityRequest(t, f, "GET", mfaAccount, other.Token, "", 200))
	if settings.Email != next {
		t.Fatal("the old session's request claims retained the former mailbox")
	}
	for _, access := range []string{console.Token, other.Token, cli.AccessToken, f.owner, sso.AccessToken, refreshed.Token} {
		profile := identityDecode[struct {
			ID    int
			Email string
		}](t, identityRequest(t, f, "POST", "/api/v1/users", access, "{}", 200))
		if profile.ID != f.ownerID || profile.Email != next {
			t.Fatal("an existing identity followed the reassigned address")
		}
	}
	identityLogin(t, f, next)
}

func TestChangeEmailGuards(t *testing.T) {
	f, mail := mfaFixture(t)
	const old = "owner@example.test"
	console := identityLogin(t, f, old).Token
	cli := identityCLI(t, f, cliFormCode(t, f, old))
	key := identityDecode[struct {
		Secret string `json:"api_key"`
	}](t, identityRequest(t, f, "POST", identityKeys, console, `{"name":"test"}`, 201))
	for _, path := range []string{changeBegin, changeFinish} {
		identityRequest(t, f, "POST", path, "", changeRequest, 401)
		for _, token := range []string{key.Secret, cli.AccessToken, f.owner, "sb_api_" + console} {
			identityRequest(t, f, "POST", path, token, changeRequest, 403)
		}
	}
	for _, test := range []struct {
		address, password string
		status            int
	}{
		{"not an email", "test-password", 400}, {"OWNER@example.test", "test-password", 400},
		{"reader@EXAMPLE.TEST", "test-password", 409}, {"new@example.test", "wrong", 403},
	} {
		mfaJSON(t, f, changeBegin, console, map[string]string{"email": test.address, "current_password": test.password}, test.status)
	}
	if len(mail.Messages) != 0 {
		t.Fatal("mail sent for rejected change")
	}
	change := beginTestChange(t, f, mail, console)
	for i := 0; i < 5; i++ {
		mfaJSON(t, f, changeFinish, console, map[string]string{"challenge": change["challenge"], "code": "wrong"}, 400)
	}
	mfaJSON(t, f, changeFinish, console, change, 400)
	if user, err := f.db.GetUserByID(t.Context(), f.ownerID); err != nil || user.Email != old {
		t.Fatal("exhausted challenge changed address")
	}
}

func TestChangeEmailRejectsAccountChanges(t *testing.T) {
	for _, tc := range []string{"password", "mfa", "taken"} {
		t.Run(tc, func(t *testing.T) {
			f, mail := mfaFixture(t)
			console := identityLogin(t, f, "owner@example.test").Token
			change := beginTestChange(t, f, mail, console)
			switch tc {
			case "password":
				identityRequest(t, f, "PATCH", "/api/v1/users/me/password", console, `{"current_password":"test-password","new_password":"updated"}`, 204)
			case "mfa":
				if err := f.db.SaveMFA(t.Context(), f.ownerID, db.MFAState{EmailEnabled: true}); err != nil {
					t.Fatal(err)
				}
			case "taken":
				if _, err := f.db.CreateUser(t.Context(), "new@example.test", "new", "unused"); err != nil {
					t.Fatal(err)
				}
			}
			mfaJSON(t, f, changeFinish, console, change, 409)
			mfaJSON(t, f, changeFinish, console, change, 400)
			if user, err := f.db.GetUserByID(t.Context(), f.ownerID); err != nil || user.Email != "owner@example.test" || len(mail.Messages) != 0 {
				t.Fatal("conflicting change took effect")
			}
		})
	}
}

func TestChangeEmailRetainsMFA(t *testing.T) {
	f, mail := mfaFixture(t)
	console := identityLogin(t, f, "owner@example.test").Token
	initial := db.MFAState{EmailEnabled: true, PasskeysJSON: "[]", RecoveryHashesJSON: fmt.Sprintf(`["%s"]`, hashToken("recovery"))}
	if err := f.db.SaveMFA(t.Context(), f.ownerID, initial); err != nil {
		t.Fatal(err)
	}
	stale := mfaLogin(t, f, "email", "recovery")
	change := beginTestChange(t, f, mail, console)
	mfaJSON(t, f, changeFinish, console, change, 200)
	mfaMessage(t, mail, `To: (owner@example.test)`)
	mfaJSON(t, f, "/auth/mfa/verify", "", mfaRequest{Challenge: stale, Method: "recovery", Code: "recovery"}, 401)
	identityRequest(t, f, "POST", mfaAccount+"/email/begin", console, ownerPassword, 409)
	user, err := f.db.GetMFA(t.Context(), f.ownerID)
	if err != nil || !user.EmailEnabled || user.RecoveryHashesJSON != initial.RecoveryHashesJSON {
		t.Fatal("MFA changed")
	}
	raw := identityRequest(t, f, "POST", "/auth/token", "", `{"email":"new@example.test","password":"test-password"}`, 202)
	id := identityDecode[struct{ Challenge string }](t, raw).Challenge
	mfaJSON(t, f, "/auth/mfa/email/send", "", mfaRequest{Challenge: id}, 200)
	code := mailboxCode(t, mail, "new@example.test")
	mfaJSON(t, f, "/auth/mfa/verify", "", mfaRequest{Challenge: id, Method: "email", Code: code}, 200)
}

func TestChangeEmailMailUnavailable(t *testing.T) {
	f := newAPIFixture(t)
	console := identityLogin(t, f, "owner@example.test").Token
	identityRequest(t, f, "POST", changeBegin, console, changeRequest, 503)
	s := mailtest.NewWithMode(t, "plain")
	s.Config.TLSMode = "starttls"
	f.server = httptest.NewServer(NewRouter(f.auth, f.db, f.objects, email.NewMailer(s.Config), "http://localhost:8080", PatchDeliveryConfig{}))
	t.Cleanup(f.server.Close)
	identityRequest(t, f, "POST", changeBegin, console, changeRequest, 502)
	if user, err := f.db.GetUserByID(t.Context(), f.ownerID); err != nil || user.Email != "owner@example.test" || len(s.Messages) != 0 {
		t.Fatal("failed delivery changed address")
	}
}
