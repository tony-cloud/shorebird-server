package handlers

import (
	"bytes"
	"fmt"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
)

func adminEmailPath(id int) string {
	return fmt.Sprintf("/api/v1/admin/users/%d/email", id)
}

func TestAdminEmailRecoveryWithoutMail(t *testing.T) {
	f, admin := newAdminMailFixture(t, email.Config{}, nil)
	ctx := t.Context()
	hash, err := auth.HashPassword("user-password")
	if err != nil {
		t.Fatal(err)
	}
	id, err := f.db.CreateUser(ctx, "pending@example.test", "Pending", hash)
	if err != nil {
		t.Fatal(err)
	}
	path := adminEmailPath(id)
	const valid = `{"email":"pending@example.test","new_email":" New@Example.TEST ","current_password":"test-password","confirm_verified":true}`
	normal := identityLogin(t, f, "outsider@example.test").Token
	cli := identityCLI(t, f, cliFormCode(t, f, "owner@example.test")).AccessToken
	key := identityDecode[struct {
		Secret string `json:"api_key"`
	}](t, identityRequest(t, f, "POST", identityKeys, admin, `{"name":"test"}`, 201))
	identityRequest(t, f, "POST", path, "", valid, 401)
	for _, token := range []string{normal, cli, f.owner, key.Secret, "sb_api_" + admin} {
		identityRequest(t, f, "POST", path, token, valid, 403)
	}
	identityRequest(t, f, "POST", adminEmailPath(0), admin, valid, 400)
	identityRequest(t, f, "POST", adminEmailPath(999999), admin, valid, 404)
	for _, bad := range []string{
		"null", "{}", valid + "{}", strings.Replace(valid, "true", "false", 1),
		strings.Replace(valid, "true", `false,"confirm_verified":true`, 1),
		strings.Replace(valid, "true", `true,"role":"admin"`, 1),
		strings.Replace(valid, `"current_password":"test-password",`, "", 1),
		strings.Replace(valid, "New@Example.TEST", "Pending@example.test", 1),
		strings.Replace(valid, "New@Example.TEST", "not an email", 1),
	} {
		identityRequest(t, f, "POST", path, admin, bad, 400)
	}
	identityRequest(t, f, "POST", path, admin, strings.Replace(valid, "pending", "Pending", 1), 409)
	identityRequest(t, f, "POST", path, admin, strings.Replace(valid, "New@", "Reader@", 1), 409)
	identityRequest(t, f, "POST", path, admin, strings.Replace(valid, "test-password", "user-password", 1), 403)
	if u, err := f.db.GetUserByID(ctx, id); err != nil || u.EmailVerified || u.Email != "pending@example.test" {
		t.Fatal("rejected change altered the account")
	}
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	got := identityDecode[map[string]any](t, identityRequest(t, f, "POST", path, admin, valid, 200))
	if len(got) != 2 || got["email"] != "new@example.test" || got["email_verified"] != true {
		t.Fatal("unexpected recovery response")
	}
	if !strings.Contains(logs.String(), fmt.Sprintf("event=admin_change_email actor_id=%d target_id=%d", f.ownerID, id)) ||
		strings.Contains(strings.ToLower(logs.String()), "@example.test") || strings.Contains(logs.String(), "test-password") {
		t.Fatal("incorrect recovery audit")
	}
	identityRequest(t, f, "POST", path, admin, valid, 409)
	identityRequest(t, f, "POST", "/auth/token", "", `{"email":"pending@example.test","password":"user-password"}`, 401)
	identityRequest(t, f, "POST", "/auth/token", "", `{"email":"new@example.test","password":"user-password"}`, 200)
}

func TestAdminEmailRecoverySessionsAndFactors(t *testing.T) {
	f, mail := mfaFixture(t)
	ctx := t.Context()
	const old = "owner@example.test"
	for _, address := range []string{old, "outsider@example.test"} {
		u, err := f.db.GetUserByEmail(ctx, address)
		if err != nil || f.db.SetUserAdmin(ctx, u.ID, true) != nil {
			t.Fatal("could not prepare server administrators")
		}
	}
	admin := identityLogin(t, f, "outsider@example.test")
	console := identityLogin(t, f, old)
	cli := identityCLI(t, f, cliFormCode(t, f, old))
	key := identityDecode[struct {
		Secret string `json:"api_key"`
	}](t, identityRequest(t, f, "POST", identityKeys, console.Token, `{"name":"test"}`, 201))
	if err := f.db.LinkSSOUserByEmail(ctx, "issuer", "subject", f.ownerID, old); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateAccountToken(ctx, f.ownerID, hashToken("legacy"), "refresh", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SaveMFA(ctx, f.ownerID, db.MFAState{EmailEnabled: true, RecoveryHashesJSON: `["digest"]`}); err != nil {
		t.Fatal(err)
	}
	before, err := f.db.GetMFA(ctx, f.ownerID)
	if err != nil {
		t.Fatal(err)
	}
	stale := mfaLogin(t, f, "email", "recovery")
	mfaJSON(t, f, "/auth/mfa/email/send", "", mfaRequest{Challenge: stale}, 200)
	code := mailboxCode(t, mail, old)
	other := identityDecode[map[string]string](t, identityRequest(t, f, "POST", mfaAccount+"/email/begin", admin.Token, ownerPassword, 200))
	otherCode := mailboxCode(t, mail, "outsider@example.test")
	path := adminEmailPath(f.ownerID)
	const valid = `{"email":"owner@example.test","new_email":"updated@example.test","current_password":"test-password","confirm_verified":true}`
	identityRequest(t, f, "POST", path, admin.Token, valid, 200)
	if len(mail.Messages) != 0 {
		t.Fatal("recovery sent mail")
	}
	for _, token := range []string{console.Token, cli.AccessToken} {
		identityRequest(t, f, "GET", "/api/v1/users/me", token, "", 401)
	}
	for _, refresh := range []string{console.RefreshToken, cli.RefreshToken, "legacy"} {
		identityRequest(t, f, "POST", "/auth/refresh", "", refreshJSON(refresh), 401)
	}
	mfaJSON(t, f, "/auth/mfa/verify", "", mfaRequest{Challenge: stale, Method: "email", Code: code}, 401)
	mfaJSON(t, f, mfaAccount+"/email/finish", admin.Token, mfaRequest{Challenge: other["challenge"], Code: otherCode}, 200)
	identityRequest(t, f, "POST", "/auth/refresh", "", refreshJSON(admin.RefreshToken), 200)
	before.Version++
	if state, err := f.db.GetMFA(ctx, f.ownerID); err != nil || state != before {
		t.Fatal("target factors changed")
	}
	if linked, err := f.db.GetSSOUserID(ctx, "issuer", "subject"); err != nil || linked != f.ownerID {
		t.Fatal("SSO identity changed")
	}
	if role, err := f.db.GetOrganizationRole(ctx, f.ownerID, f.app.OrganizationID); err != nil || role != "admin" {
		t.Fatal("organization role changed")
	}
	profile := identityDecode[map[string]any](t, identityRequest(t, f, "GET", "/api/v1/users/me", key.Secret, "", 200))
	if profile["email"] != "updated@example.test" || profile["is_admin"] != true {
		t.Fatal("personal key lost access to the server admin account")
	}
	raw := identityRequest(t, f, "POST", "/auth/token", "", `{"email":"updated@example.test","password":"test-password"}`, 202)
	login := identityDecode[struct{ Challenge string }](t, raw)
	mfaJSON(t, f, "/auth/mfa/email/send", "", mfaRequest{Challenge: login.Challenge}, 200)
	newCode := mailboxCode(t, mail, "updated@example.test")
	mfaJSON(t, f, "/auth/mfa/verify", "", mfaRequest{Challenge: login.Challenge, Method: "email", Code: newCode}, 200)
}

func TestAdminEmailRecoverySelf(t *testing.T) {
	f, admin := newAdminMailFixture(t, email.Config{}, nil)
	const valid = `{"email":"owner@example.test","new_email":"updated@example.test","current_password":"test-password","confirm_verified":true}`
	identityRequest(t, f, "POST", adminEmailPath(f.ownerID), admin, valid, 200)
	identityRequest(t, f, "GET", "/api/v1/admin/users", admin, "", 401)
	fresh := identityLogin(t, f, "updated@example.test")
	identityRequest(t, f, "GET", "/api/v1/admin/users", fresh.Token, "", 200)
}

func TestAdminEmailRecoveryPasswordAttempts(t *testing.T) {
	f, admin := newAdminMailFixture(t, email.Config{}, nil)
	const bad = `{"email":"owner@example.test","new_email":"updated@example.test","current_password":"wrong","confirm_verified":true}`
	for i := 0; i < reauthMaxFailures; i++ {
		identityRequest(t, f, "POST", adminEmailPath(f.ownerID), admin, bad, 403)
	}
	identityRequest(t, f, "POST", adminEmailPath(f.ownerID), admin, strings.Replace(bad, "wrong", "test-password", 1), 429)
}
