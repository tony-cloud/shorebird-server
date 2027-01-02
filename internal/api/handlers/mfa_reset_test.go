package handlers

import (
	"fmt"
	"testing"
)

func TestMFAAdminReset(t *testing.T) {
	f, mail := mfaFixture(t)
	const addr = "owner@example.test"
	const actor = "outsider@example.test"
	admin, err := f.db.GetUserByEmail(t.Context(), actor)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.SetUserAdmin(t.Context(), admin.ID, true); err != nil {
		t.Fatal(err)
	}
	acting := identityLogin(t, f, actor)
	owner := identityLogin(t, f, addr)
	before, err := f.db.GetUserByID(t.Context(), f.ownerID)
	if err != nil {
		t.Fatal(err)
	}
	cli := identityCLI(t, f, cliFormCode(t, f, actor))
	codes := enrollTestEmail(t, f, mail, owner.Token)
	loginID := mfaLogin(t, f, "email", "recovery")
	begin := identityRequest(t, f, "POST", mfaAccount+"/passkeys/begin", owner.Token, ownerPassword, 200)
	enrollID := identityDecode[struct{ Challenge string }](t, begin).Challenge
	state, err := f.db.GetMFA(t.Context(), f.ownerID)
	if err != nil {
		t.Fatal(err)
	}
	staleCLI := globalCodeStore.issue(before, state.Version)
	path := fmt.Sprintf("/api/v1/admin/users/%d/mfa/reset", f.ownerID)
	const valid = `{"email":"owner@example.test","current_password":"test-password","confirm_reset":true}`
	for _, token := range []string{owner.Token, cli.AccessToken, f.outsider, "sb_api_" + acting.Token} {
		identityRequest(t, f, "POST", path, token, valid, 403)
	}
	identityRequest(t, f, "POST", path, "", valid, 401)
	identityRequest(t, f, "POST", path, acting.Token, `{"email":"owner@example.test","current_password":"test-password"}`, 400)
	identityRequest(t, f, "POST", path, acting.Token, `{"email":"OWNER@example.test","current_password":"test-password","confirm_reset":true}`, 400)
	identityRequest(t, f, "POST", path, acting.Token, `{"email":"owner@example.test","current_password":"incorrect","confirm_reset":true}`, 403)
	mfaJSON(t, f, "/auth/mfa/status", "", mfaRequest{Challenge: loginID}, 200)
	if got := identityDecode[map[string]bool](t, identityRequest(t, f, "POST", path, acting.Token, valid, 200)); !got["reset"] {
		t.Fatal("missing reset confirmation")
	}
	identityRequest(t, f, "GET", mfaAccount, owner.Token, "", 401)
	identityRequest(t, f, "POST", "/auth/refresh", "", refreshJSON(owner.RefreshToken), 401)
	identityRequest(t, f, "POST", "/auth/token", "", "grant_type=authorization_code&code="+staleCLI, 400)
	identityRequest(t, f, "GET", mfaAccount, acting.Token, "", 200)
	mfaJSON(t, f, "/auth/mfa/verify", "", mfaRequest{Challenge: loginID, Method: "recovery", Code: codes[0]}, 401)
	mfaJSON(t, f, mfaAccount+"/passkeys/finish", owner.Token, mfaRequest{Challenge: enrollID}, 401)
	newOwner := identityLogin(t, f, addr)
	mfaJSON(t, f, mfaAccount+"/passkeys/finish", newOwner.Token, mfaRequest{Challenge: enrollID}, 400)
	after, err := f.db.GetUserByID(t.Context(), f.ownerID)
	if err != nil || after.Email != before.Email || after.PasswordHash != before.PasswordHash || after.EmailVerified != before.EmailVerified || after.IsAdmin != before.IsAdmin {
		t.Fatal("reset changed user profile")
	}
	cleared, err := f.db.GetMFA(t.Context(), f.ownerID)
	if err != nil || cleared.Version != state.Version+1 || cleared.EmailEnabled || cleared.PasskeysJSON != "[]" || cleared.RecoveryHashesJSON != "[]" {
		t.Fatal("reset did not clear all factors")
	}
}

func TestMFAAdminResetPasswordAttempts(t *testing.T) {
	f := newAPIFixture(t)
	if err := f.db.SetUserAdmin(t.Context(), f.ownerID, true); err != nil {
		t.Fatal(err)
	}
	acting := identityLogin(t, f, "owner@example.test")
	path := fmt.Sprintf("/api/v1/admin/users/%d/mfa/reset", f.ownerID)
	const bad = `{"email":"owner@example.test","current_password":"incorrect","confirm_reset":true}`
	for i := 0; i < reauthMaxFailures; i++ {
		identityRequest(t, f, "POST", path, acting.Token, bad, 403)
	}
	identityRequest(t, f, "POST", path, acting.Token, bad, 429)
}
