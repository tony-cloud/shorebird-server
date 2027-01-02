package handlers

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
)

func TestServerAdminChanges(t *testing.T) {
	f := newAPIFixture(t)
	ctx := t.Context()
	const grant = `{"is_admin":true}`
	const revoke = `{"is_admin":false}`
	path := func(id int) string { return fmt.Sprintf("/api/v1/admin/users/%d/admin", id) }
	bootstrap, err := f.db.GetUserByEmail(ctx, "bootstrap@example.test")
	if err != nil || f.db.ClearMustChangePassword(ctx, bootstrap.ID) != nil {
		t.Fatal("missing initial admin")
	}
	admin := identityLogin(t, f, bootstrap.Email).Token
	owner := identityLogin(t, f, "owner@example.test").Token
	cli := identityCLI(t, f, cliFormCode(t, f, bootstrap.Email)).AccessToken
	key := identityDecode[struct {
		Secret string `json:"api_key"`
	}](t, identityRequest(t, f, "POST", identityKeys, admin, `{"name":"test"}`, 201))
	identityRequest(t, f, "POST", path(f.ownerID), "", grant, 401)
	for _, token := range []string{owner, cli, key.Secret, "sb_api_" + admin, f.owner} {
		identityRequest(t, f, "POST", path(f.ownerID), token, grant, 403)
	}
	identityRequest(t, f, "POST", path(bootstrap.ID), admin, revoke, 409)
	identityRequest(t, f, "POST", path(99999), admin, grant, 404)
	identityRequest(t, f, "POST", path(0), admin, grant, 400)
	unverified, err := f.db.CreateUser(ctx, "unverified@example.test", "unverified", "unused")
	if err != nil {
		t.Fatal(err)
	}
	identityRequest(t, f, "POST", path(unverified), admin, grant, 409)
	identityRequest(t, f, "POST", path(f.ownerID), admin, grant, 204)
	identityRequest(t, f, "GET", "/api/v1/admin/users", owner, "", 200)
	for _, body := range []string{"{}", `null`, `{"is_admin":null}`, `{"is_admin":"false"}`, `{"is_admin":true,"is_admin":false}`, `{"is_admin":false,"role":"admin"}`, revoke + "{}"} {
		identityRequest(t, f, "POST", path(f.ownerID), admin, body, 400)
	}
	identityRequest(t, f, "GET", "/api/v1/admin/users", owner, "", 200)
	identityRequest(t, f, "POST", path(f.ownerID), admin, revoke, 204)
	identityRequest(t, f, "GET", "/api/v1/admin/users", owner, "", 403)
	if role, err := f.db.GetOrganizationRole(ctx, f.ownerID, f.app.OrganizationID); err != nil || role != "admin" {
		t.Fatal("server role change affected organization")
	}
	identityRequest(t, f, "POST", path(f.ownerID), admin, grant, 204)
	identityRequest(t, f, "POST", path(bootstrap.ID), admin, revoke, 204)
	identityRequest(t, f, "POST", path(f.ownerID), admin, revoke, 403)
	identityRequest(t, f, "POST", path(f.ownerID), owner, revoke, 409)
}

func TestAccountPasswordChange(t *testing.T) {
	f, mail := mfaFixture(t)
	const path = "/api/v1/users/me/password"
	token := identityLogin(t, f, "owner@example.test").Token
	for _, password := range []string{"", "short", strings.Repeat("a", 73)} {
		identityRequest(t, f, "PATCH", path, token, fmt.Sprintf(`{"current_password":"test-password","new_password":%q}`, password), 400)
	}
	identityRequest(t, f, "PATCH", path, token, `{"current_password":"wrong","new_password":"updated"}`, 403)
	enroll := identityDecode[map[string]string](t, identityRequest(t, f, "POST", mfaAccount+"/email/begin", token, ownerPassword, 200))
	code := mailboxCode(t, mail, "owner@example.test")
	identityRequest(t, f, "PATCH", path, token, `{"current_password":"test-password","new_password":"updated"}`, 204)
	mfaJSON(t, f, mfaAccount+"/email/finish", token, mfaRequest{Challenge: enroll["challenge"], Code: code}, 409)
	identityRequest(t, f, "POST", "/auth/token", "", ownerLogin, 401)
	identityRequest(t, f, "POST", "/auth/token", "", `{"email":"owner@example.test","password":"updated"}`, 200)
	bootstrap := identityLogin(t, f, "bootstrap@example.test").Token
	identityRequest(t, f, "PATCH", path, bootstrap, `{"new_password":"updated"}`, 204)
	identityRequest(t, f, "PATCH", path, bootstrap, `{"new_password":"updated-again"}`, 403)
}

// Return a credential snapshot that was current when read, then commit a reset
// before the request proceeds to its password check and conditional write.
type resettingStore struct {
	db.Store
	reads int
}

func (s *resettingStore) GetUserByID(ctx context.Context, uid int) (*db.UserRow, error) {
	u, err := s.Store.GetUserByID(ctx, uid)
	s.reads++
	if err == nil && s.reads == 2 {
		err = s.ResetPasswordWithToken(ctx, hashToken("reset"), "replacement")
	}
	return u, err
}

func TestConcurrentResetRejectsStalePassword(t *testing.T) {
	for _, tc := range []struct{ method, path, body string }{
		{"PATCH", "/api/v1/users/me/password", `{"current_password":"test-password","new_password":"updated"}`},
		{"POST", mfaAccount + "/email/disable", ownerPassword},
	} {
		t.Run(tc.path, func(t *testing.T) {
			f := newAPIFixture(t)
			token := identityLogin(t, f, "owner@example.test").Token
			ctx := t.Context()
			if err := f.db.SaveMFA(ctx, f.ownerID, db.MFAState{EmailEnabled: true}); err != nil {
				t.Fatal(err)
			}
			if err := f.db.CreateEmailToken(ctx, f.ownerID, "owner@example.test", hashToken("reset"), "password_reset", time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			f.server = httptest.NewServer(NewRouter(f.auth, &resettingStore{Store: f.db}, f.objects, nil, "", PatchDeliveryConfig{}))
			t.Cleanup(f.server.Close)
			identityRequest(t, f, tc.method, tc.path, token, tc.body, 409)
			user, err := f.db.GetUserByID(ctx, f.ownerID)
			if err != nil || user.PasswordHash != "replacement" {
				t.Fatal("stale password overwrote reset")
			}
			state, err := f.db.GetMFA(ctx, f.ownerID)
			if err != nil || !state.EmailEnabled {
				t.Fatal("stale password disabled MFA")
			}
		})
	}
}

func TestAccountPasswordForms(t *testing.T) {
	f := newAPIFixture(t)
	cli := string(identityRequest(t, f, "GET", "/auth/login?continue="+url.QueryEscape(cliCallback), "", "", 200))
	reset := string(identityRequest(t, f, "GET", "/auth/password-reset?token="+url.QueryEscape(`"><script>bad()</script>`), "", "", 200))
	for _, form := range []string{cli, reset} {
		if !strings.Contains(form, `type="button" aria-controls="password"`) || !strings.Contains(form, `field.type = show ? 'text' : 'password'`) {
			t.Fatal("missing password visibility control")
		}
	}
	if !strings.Contains(reset, `type="button" aria-controls="confirm"`) || !strings.Contains(reset, `if (!matches())`) || strings.Contains(reset, `<script>bad()`) {
		t.Fatal("missing independent confirmation or unsafe reset token")
	}
}

func TestBeginSignInRejectsStaleCredentials(t *testing.T) {
	f := newAPIFixture(t)
	user, err := f.db.GetUserByID(t.Context(), f.ownerID)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("changed")
	if err != nil || f.db.UpdateUserPassword(t.Context(), f.ownerID, hash) != nil {
		t.Fatal("could not change password")
	}
	h := &AuthHandler{DB: f.db, AuthService: f.auth}
	res := httptest.NewRecorder()
	h.beginSignIn(res, httptest.NewRequest("POST", "/auth/token", nil), user, loginTarget{})
	if res.Code != 401 {
		t.Fatalf("stale credentials returned %d", res.Code)
	}
}
