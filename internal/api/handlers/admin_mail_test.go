package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
	"github.com/shorebird-server/internal/email/mailtest"
)

const (
	smtpPath   = "/api/v1/admin/smtp"
	invitePath = "/api/v1/admin/invitations"
	acceptPath = "/auth/invitations/accept"
)

func newAdminMailFixture(t *testing.T, cfg email.Config, key []byte) (*apiFixture, string) {
	t.Helper()
	f := newAPIFixture(t)
	if err := f.db.SetUserAdmin(t.Context(), f.ownerID, true); err != nil {
		t.Fatal(err)
	}
	m := email.NewManagedMailer(cfg, f.db, key)
	f.server = httptest.NewServer(NewRouter(f.auth, f.db, f.objects, m, "https://console.example.test/", PatchDeliveryConfig{}))
	t.Cleanup(f.server.Close)
	return f, identityLogin(t, f, "owner@example.test").Token
}

func TestAdminMailPermissions(t *testing.T) {
	f, admin := newAdminMailFixture(t, email.Config{}, nil)
	normal := identityLogin(t, f, "outsider@example.test").Token
	cli := identityCLI(t, f, cliFormCode(t, f, "owner@example.test")).AccessToken
	for _, route := range []struct{ method, path string }{
		{"GET", smtpPath}, {"PUT", smtpPath}, {"POST", smtpPath + "/test"}, {"POST", invitePath},
		{"POST", "/api/v1/admin/users/1/verify-email"}, {"POST", "/api/v1/admin/users/1/resend-verification"},
	} {
		identityRequest(t, f, route.method, route.path, "", "{}", 401)
		for _, token := range []string{normal, cli, f.owner, "sb_api_" + admin} {
			identityRequest(t, f, route.method, route.path, token, "{}", 403)
		}
	}
	view := identityDecode[email.Settings](t, identityRequest(t, f, "GET", smtpPath, admin, "", 200))
	if view.Editable || view.Configured {
		t.Fatal("exposed SMTP without a key or server")
	}
	identityRequest(t, f, "PUT", smtpPath, admin, "{}", 503)
	identityRequest(t, f, "POST", smtpPath+"/test", admin, `{"to":"user@example.test"}`, 503)
	identityRequest(t, f, "POST", invitePath, admin, `{"email":"user@example.test"}`, 503)
}

func TestAdminMailSettings(t *testing.T) {
	s := mailtest.New(t)
	f, admin := newAdminMailFixture(t, email.Config{RootCAs: s.Config.RootCAs}, make([]byte, 32))
	body := fmt.Sprintf(`{"host":%q,"port":%s,"username":"smtp-user","password":"smtp-password","from":"from@example.test","tls_mode":"starttls"}`, s.Config.Host, s.Config.Port)
	for _, v := range [][]byte{
		identityRequest(t, f, "PUT", smtpPath, admin, body, 200),
		identityRequest(t, f, "GET", smtpPath, admin, "", 200),
		identityRequest(t, f, "PUT", smtpPath, admin, strings.Replace(body, "smtp-password", "", 1), 200),
		identityRequest(t, f, "PUT", smtpPath, admin, strings.Replace(body, `"password":"smtp-password",`, "", 1), 200),
	} {
		view := identityDecode[email.Settings](t, v)
		if !view.Configured || !view.Editable || !view.PasswordSet || bytes.Contains(v, []byte("smtp-password")) || bytes.Contains(v, []byte(`"password":`)) {
			t.Fatal("SMTP response exposed credentials or lost settings")
		}
	}
	sealed, err := f.db.GetSetting(t.Context(), email.SettingKey)
	if err != nil || sealed == "" || strings.Contains(sealed, "smtp-password") {
		t.Fatal("missing or plaintext SMTP override")
	}
	generic := identityRequest(t, f, "PUT", "/api/v1/admin/settings", admin, `{"smtp_config":"overwrite"}`, 200)
	if bytes.Contains(generic, []byte(email.SettingKey)) || bytes.Contains(generic, []byte(sealed)) {
		t.Fatal("generic settings exposed SMTP override")
	}
	if got, err := f.db.GetSetting(t.Context(), email.SettingKey); err != nil || got != sealed {
		t.Fatal("generic settings changed SMTP override")
	}
	defaults := redactedSettings(nil)
	if defaults["registration_enabled"] != "false" || defaults["sso_registration_enabled"] != "false" {
		t.Fatal("missing settings should keep registration disabled")
	}
	identityRequest(t, f, "POST", smtpPath+"/test", admin, `{"to":"a@example.test\r\nBcc: b@example.test"}`, 400)
	identityRequest(t, f, "POST", smtpPath+"/test", admin, `{"to":"a@example.test","host":"untrusted.test"}`, 200)
	if msg := <-s.Messages; !strings.Contains(msg, "To: a@example.test") || !strings.Contains(msg, "SMTP test") {
		t.Fatal("test message did not reach the configured server")
	}
}

func acceptInviteBody(token string) string {
	return fmt.Sprintf(`{"token":%q,"name":" New user ","password":"test-password","email":"owner@example.test","is_admin":true}`, token)
}

func TestAdminMailInvitation(t *testing.T) {
	s := mailtest.New(t)
	f, admin := newAdminMailFixture(t, s.Config, nil)
	const addr = "new@example.test"
	body := `{"email":" New@Example.Test "}`
	identityRequest(t, f, "POST", invitePath, admin, `{"email":"invalid"}`, 400)
	identityRequest(t, f, "POST", invitePath, admin, `{"email":"Owner@example.test"}`, 409)
	sent := identityRequest(t, f, "POST", invitePath, admin, body, 201)
	if response := identityDecode[map[string]string](t, sent); len(response) != 1 || response["email"] != addr {
		t.Fatal("invitation response should contain the email only")
	}
	msg := <-s.Messages
	match := regexp.MustCompile(`https://console\.example\.test/dashboard#invite=([A-Za-z0-9_-]+)`).FindStringSubmatch(msg)
	if len(match) != 2 || !strings.Contains(msg, "To: "+addr) {
		t.Fatal("missing invitation link or wrong recipient")
	}
	token := match[1]
	identityRequest(t, f, "POST", acceptPath, "", strings.Replace(acceptInviteBody(token), "test-password", "abc", 1), 400)
	response := identityDecode[map[string]string](t, identityRequest(t, f, "POST", acceptPath, "", acceptInviteBody(token), 201))
	if len(response) != 1 || response["email"] != addr {
		t.Fatal("acceptance should only return the invited address")
	}
	user, err := f.db.GetUserByEmail(t.Context(), addr)
	if err != nil || user.IsAdmin || !user.EmailVerified || user.Name != "New user" || auth.CheckPassword(user.PasswordHash, "test-password") != nil {
		t.Fatal("incorrect invited account")
	}
	orgs, err := f.db.GetOrganizationsByUserID(t.Context(), user.ID)
	if err != nil || len(orgs) != 1 || orgs[0].Role != "admin" || orgs[0].OrgID == f.app.OrganizationID {
		t.Fatal("missing private organization")
	}
	identityRequest(t, f, "POST", acceptPath, "", acceptInviteBody(token), 400)
	expired := generateURLToken()
	if err := f.db.CreateInvitation(t.Context(), "expired@example.test", hashToken(expired), f.ownerID, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	identityRequest(t, f, "POST", acceptPath, "", acceptInviteBody(expired), 400)
}

func TestAdminMailManualInvitation(t *testing.T) {
	f, admin := newAdminMailFixture(t, email.Config{}, nil)
	const manual = `{"email":"private@example.test","delivery":"manual","confirm_verified":true}`
	identityRequest(t, f, "POST", invitePath, admin, strings.Replace(manual, "true", "false", 1), 400)
	identityRequest(t, f, "POST", invitePath, admin, strings.Replace(manual, "private@", "owner@", 1), 409)
	identityRequest(t, f, "POST", invitePath, admin, strings.Replace(manual, "manual", "sms", 1), 400)
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	req, err := http.NewRequest(http.MethodPost, f.server.URL+invitePath, strings.NewReader(manual))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+admin)
	req.Header.Set("Content-Type", "application/json")
	req.Host = "untrusted.example.test"
	res, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var reply struct {
		URL     string    `json:"invite_url"`
		Expires time.Time `json:"expires_at"`
	}
	if res.StatusCode != 201 || res.Header.Get("Cache-Control") != "no-store" || json.NewDecoder(res.Body).Decode(&reply) != nil {
		t.Fatal("manual invitation not delivered privately")
	}
	token, ok := strings.CutPrefix(reply.URL, "https://console.example.test/dashboard#invite=")
	if !ok || len(token) != 43 || time.Until(reply.Expires) > time.Hour || time.Until(reply.Expires) < 59*time.Minute {
		t.Fatal("manual invitation has wrong destination or lifetime")
	}
	if strings.Contains(logs.String(), token) || !strings.Contains(logs.String(), "event=admin_manual_invitation actor_id=") {
		t.Fatal("incorrect invitation audit")
	}
	identityRequest(t, f, "POST", acceptPath, "", acceptInviteBody(token), 201)
	identityRequest(t, f, "POST", acceptPath, "", acceptInviteBody(token), 400)
	identityRequest(t, f, "POST", invitePath, admin, manual, 409)
	for _, base := range []string{"", "http://example.test", "https://user:pass@example.test", "https://example.test#frag", "https://example.test?query"} {
		if _, valid := invitationBaseURL(base); valid {
			t.Fatal("accepted untrusted or malformed origin")
		}
	}
	for _, base := range []string{"http://localhost:8080", "http://127.0.0.1:8081", "https://console.example.test"} {
		if _, valid := invitationBaseURL(base); !valid {
			t.Fatal("rejected valid origin")
		}
	}
}

func TestAdminMailVerifyAndResend(t *testing.T) {
	s := mailtest.New(t)
	f, admin := newAdminMailFixture(t, s.Config, nil)
	uid, err := f.db.CreateUser(t.Context(), "legacy@example.test", "Legacy", "unused")
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/v1/admin/users/%d/", uid)
	identityRequest(t, f, "POST", path+"resend-verification", admin, "", 200)
	if msg := <-s.Messages; !strings.Contains(msg, "To: legacy@example.test") || !strings.Contains(msg, "https://console.example.test/dashboard#verify=") {
		t.Fatal("resend missing verification link or stored recipient")
	}
	const confirm = `{"email":"legacy@example.test","confirm_verified":true}`
	for _, bad := range []string{"", strings.Replace(confirm, "true", "false", 1), strings.Replace(confirm, "legacy", "other", 1)} {
		identityRequest(t, f, "POST", path+"verify-email", admin, bad, 400)
	}
	normal := identityLogin(t, f, "outsider@example.test").Token
	identityRequest(t, f, "POST", path+"verify-email", normal, confirm, 403)
	if u, err := f.db.GetUserByID(t.Context(), uid); err != nil || u.EmailVerified {
		t.Fatal("account verified without approval")
	}
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	identityRequest(t, f, "POST", path+"verify-email", admin, confirm, 204)
	if u, err := f.db.GetUserByID(t.Context(), uid); err != nil || !u.EmailVerified {
		t.Fatal("manual approval failed")
	}
	if !strings.Contains(logs.String(), fmt.Sprintf("event=admin_verify_email actor_id=%d target_id=%d", f.ownerID, uid)) || strings.Contains(logs.String(), "legacy@example.test") {
		t.Fatal("incorrect approval audit")
	}
	identityRequest(t, f, "POST", path+"resend-verification", admin, "", 409)
}

type revokeTrackingStore struct {
	db.Store
	revoked chan string
}

func (s revokeTrackingStore) RevokeInvitation(ctx context.Context, tokenHash string) error {
	err := s.Store.RevokeInvitation(ctx, tokenHash)
	s.revoked <- tokenHash
	return err
}
func TestAdminMailDeliveryFailure(t *testing.T) {
	s := mailtest.New(t)
	cfg := s.Config
	cfg.Username = "smtp-user"
	cfg.Password = "wrong-password"
	f, admin := newAdminMailFixture(t, cfg, nil)
	store := revokeTrackingStore{f.db, make(chan string, 1)}
	f.server = httptest.NewServer(NewRouter(f.auth, store, f.objects, email.NewMailer(cfg), "https://console.example.test", PatchDeliveryConfig{}))
	t.Cleanup(f.server.Close)
	body := identityRequest(t, f, "POST", invitePath, admin, `{"email":"failure@example.test"}`, 503)
	if len(store.revoked) != 1 || bytes.Contains(body, []byte(cfg.Password)) || bytes.Contains(body, []byte("invite_url")) {
		t.Fatal("failed delivery did not revoke the invitation safely")
	}
	if _, err := f.db.AcceptInvitation(t.Context(), <-store.revoked, "Failure", "unused"); !db.NoRow(err) {
		t.Fatal("failed invitation could still be accepted")
	}
}
