package handlers

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
)

const (
	identityKeys     = "/auth/api/api-keys"
	identitySessions = "/auth/api/sessions"
)

func identityRequest(t *testing.T, f *apiFixture, method, path, token, body string, want int) []byte {
	t.Helper()
	req, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.1")
	req.Header.Set("User-Agent", strings.Repeat("x", 600))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		contentType := "application/json"
		if strings.HasPrefix(body, "grant_type=") || strings.HasPrefix(path, "/auth/revoke") {
			contentType = "application/x-www-form-urlencoded"
		}
		req.Header.Set("Content-Type", contentType)
	}
	res, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != want || want == 204 && len(data) != 0 {
		t.Fatalf("%s %s got %d, want %d", method, req.URL.Path, res.StatusCode, want)
	}
	if want < 300 && (strings.HasPrefix(path, "/auth/") || strings.HasSuffix(path, "/keys")) && res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s lacks no-store", method, req.URL.Path)
	}
	return data
}

func identityDecode[T any](t *testing.T, body []byte) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func identityLogin(t *testing.T, f *apiFixture, email string) models.AuthTokenResponse {
	t.Helper()
	body := fmt.Sprintf(`{"email":%q,"password":"test-password","origin":"cli"}`, email)
	return identityDecode[models.AuthTokenResponse](t, identityRequest(t, f, "POST", "/auth/token", "", body, 200))
}

func identitySID(t *testing.T, f *apiFixture, jwt string) string {
	t.Helper()
	claims, err := f.auth.ValidateToken(jwt)
	if err != nil || uuid.Validate(claims.SessionID) != nil {
		t.Fatalf("expected signed session: %v", err)
	}
	return claims.SessionID
}

func identityCLI(t *testing.T, f *apiFixture, code string) oauthTokenResponse {
	t.Helper()
	form := "grant_type=authorization_code&code=" + url.QueryEscape(code) + "&client_id=console&origin=console"
	return identityDecode[oauthTokenResponse](t, identityRequest(t, f, "POST", "/auth/token", "", form, 200))
}

func refreshJSON(token string) string {
	return fmt.Sprintf(`{"refresh_token":%q,"origin":"console"}`, token)
}

func refreshForm(token string) string {
	return "grant_type=refresh_token&refresh_token=" + url.QueryEscape(token) + "&client_id=console"
}

func TestLoginSessionIdentityAndRevocation(t *testing.T) {
	f := newAPIFixture(t)
	first := identityLogin(t, f, "owner@example.test")
	second := identityLogin(t, f, "owner@example.test")
	other := identityLogin(t, f, "outsider@example.test")
	sid := identitySID(t, f, first.Token)
	if sid == identitySID(t, f, second.Token) {
		t.Fatal("separate logins shared a session")
	}
	rows := identityDecode[struct{ Sessions []sessionInfo }](t, identityRequest(t, f, "GET", identitySessions, first.Token, "", 200)).Sessions
	if len(rows) != 2 {
		t.Fatalf("expected only the two owner sessions, got %d", len(rows))
	}
	for _, s := range rows {
		if s.Current != (s.ID == sid) || s.Name != "Shorebird Console" || s.IP != "127.0.0.1" || len(s.UserAgent) != 512 || s.LastUsedAt.IsZero() {
			t.Fatal("incorrect session metadata")
		}
	}
	identityRequest(t, f, "DELETE", identitySessions+"/"+sid, other.Token, "", 404)
	identityRequest(t, f, "POST", "/auth/refresh", "sb_api_"+first.Token, "", 401)
	form := identityDecode[oauthTokenResponse](t, identityRequest(t, f, "POST", "/auth/token", "", refreshForm(first.RefreshToken), 200))
	invalid := identityDecode[map[string]string](t, identityRequest(t, f, "POST", "/auth/token", "", refreshForm(first.RefreshToken), 400))
	if invalid["error"] != "invalid_grant" {
		t.Fatal("expected OAuth invalid_grant on replay")
	}
	js := identityDecode[models.AuthTokenResponse](t, identityRequest(t, f, "POST", "/auth/refresh", "", refreshJSON(form.RefreshToken), 200))
	renew := identityDecode[models.AuthTokenResponse](t, identityRequest(t, f, "POST", "/auth/refresh", js.Token, "", 200))
	identityRequest(t, f, "POST", "/auth/refresh", "", refreshJSON(js.RefreshToken), 401)
	identityRequest(t, f, "DELETE", identitySessions+"/current", renew.Token, "", 204)
	for _, token := range []string{first.Token, form.AccessToken, js.Token, renew.Token} {
		if identitySID(t, f, token) != sid {
			t.Fatal("renewal changed the session ID")
		}
		identityRequest(t, f, "GET", "/api/v1/users/me", token, "", 401)
		identityRequest(t, f, "POST", "/auth/refresh", token, "", 401)
	}
	identityRequest(t, f, "POST", "/auth/token", "", refreshForm(renew.RefreshToken), 400)
	identityRequest(t, f, "POST", "/auth/refresh", "", refreshJSON(renew.RefreshToken), 401)
	identityRequest(t, f, "GET", identitySessions, second.Token, "", 200)
	cli := identityCLI(t, f, globalCodeStore.set("owner@example.test"))
	identityRequest(t, f, "DELETE", identitySessions+"/"+identitySID(t, f, cli.AccessToken), second.Token, "", 204)
	identityRequest(t, f, "GET", identityKeys, cli.AccessToken, "", 401)
	identityRequest(t, f, "POST", "/auth/token", "", refreshForm(cli.RefreshToken), 400)
	identityRequest(t, f, "POST", "/auth/refresh", cli.AccessToken, "", 401)
	identityRequest(t, f, "POST", "/auth/revoke?token=example", "", "client_id=shorebird-cli", 400)
	identityRequest(t, f, "POST", "/auth/revoke", "", "token="+strings.Repeat("x", 17000), 400)
	for _, secret := range []string{"unknown", second.RefreshToken, second.RefreshToken} {
		identityRequest(t, f, "POST", "/auth/revoke", "", "token_type_hint=refresh_token&client_id=shorebird-cli&token="+secret, 200)
	}
	identityRequest(t, f, "GET", "/api/v1/users/me", second.Token, "", 401)
	identityRequest(t, f, "POST", "/auth/refresh", second.Token, "", 401)
	identityRequest(t, f, "POST", "/auth/token", "", refreshForm(second.RefreshToken), 400)
}

func TestCLIAndLegacyRefreshNeverGrantConsoleAccess(t *testing.T) {
	f := newAPIFixture(t)
	cli := identityCLI(t, f, globalCodeStore.set("owner@example.test"))
	const old = "old-account-token"
	if err := f.db.CreateAccountToken(t.Context(), f.ownerID, hashToken(old), "refresh", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	oldLogin := identityDecode[oauthTokenResponse](t, identityRequest(t, f, "POST", "/auth/token", "", refreshForm(old), 200))
	identityRequest(t, f, "POST", "/auth/token", "", refreshForm(old), 400)
	for _, token := range []string{cli.AccessToken, oldLogin.AccessToken, f.owner, "sb_api_" + f.owner} {
		next := identityDecode[models.AuthTokenResponse](t, identityRequest(t, f, "POST", "/auth/refresh", token, "", 200))
		wrapped := identityDecode[models.AuthTokenResponse](t, identityRequest(t, f, "POST", "/auth/refresh", "sb_api_"+next.Token, "", 200))
		js := identityDecode[models.AuthTokenResponse](t, identityRequest(t, f, "POST", "/auth/refresh", "", refreshJSON(wrapped.RefreshToken), 200))
		form := identityDecode[oauthTokenResponse](t, identityRequest(t, f, "POST", "/auth/token", "", refreshForm(js.RefreshToken), 200))
		for _, jwt := range []string{next.Token, wrapped.Token, js.Token, form.AccessToken} {
			if identitySID(t, f, jwt) != identitySID(t, f, next.Token) {
				t.Fatal("restricted session changed on refresh")
			}
			identityRequest(t, f, "GET", identitySessions, jwt, "", 200)
			identityRequest(t, f, "GET", identityKeys, jwt, "", 200)
			identityRequest(t, f, "DELETE", identitySessions+"/current", jwt, "", 403)
			identityRequest(t, f, "POST", identityKeys, jwt, `{"name":"forbidden"}`, 403)
			identityRequest(t, f, "DELETE", identityKeys+"/1", jwt, "", 403)
		}
	}
}

type issuedKey struct {
	db.APIKey
	Secret string `json:"api_key"`
}

func TestPersonalAndServiceKeyHTTP(t *testing.T) {
	f := newAPIFixture(t)
	console := identityLogin(t, f, "owner@example.test").Token
	other := identityLogin(t, f, "outsider@example.test").Token
	member := identityLogin(t, f, "reader@example.test").Token
	cli := identityCLI(t, f, globalCodeStore.set("owner@example.test")).AccessToken
	base := fmt.Sprintf("/api/v1/organizations/%d/service-accounts", f.app.OrganizationID)
	create := func(name string) string {
		result := identityDecode[struct{ ID int64 }](t, identityRequest(t, f, "POST", base, cli, fmt.Sprintf(`{"name":%q}`, name), 201))
		return fmt.Sprintf("%s/%d", base, result.ID)
	}
	account, another := create("worker"), create("another")
	keys := account + "/keys"
	const valid = `{"name":"  build 雪  "}`
	for _, path := range []string{identityKeys, keys} {
		for _, body := range []string{"{}", "null", "{\"name\":\"\xff\"}", `{"name":" "}`, `{"name":"x\u0000"}`, `{"name":"x\n"}`,
			fmt.Sprintf(`{"name":%q}`, strings.Repeat("雪", 65)), valid + "{}", `{"name":"x","scope":"api"}`,
			`{"name":"x","scopes":[]}`, `{"name":"x","unknown":true}`, `{"name":"x","name":"y"}`,
			`{"name":"x","expires_in_days":0}`, `{"name":"x","expires_in_days":366}`, `{"name":"x","expires_in_days":1.2}`,
			`{"name":"x","expires_in_days":"1"}`, valid + strings.Repeat(" ", 17000)} {
			identityRequest(t, f, "POST", path, console, body, 400)
		}
		for _, token := range []string{cli, f.owner, "sb_api_" + console} {
			identityRequest(t, f, "POST", path, token, valid, 403)
		}
	}
	identityRequest(t, f, "POST", keys, member, valid, 403)
	personal := identityDecode[issuedKey](t, identityRequest(t, f, "POST", identityKeys, console, valid, 201))
	service := identityDecode[issuedKey](t, identityRequest(t, f, "POST", keys, console, `{"name":"build 雪","expires_in_days":null}`, 201))
	if personal.ExpiresAt == nil || time.Until(*personal.ExpiresAt) < 365*24*time.Hour-time.Minute || time.Until(*personal.ExpiresAt) > 365*24*time.Hour || service.ExpiresAt != nil {
		t.Fatal("invalid key lifetime")
	}
	for _, key := range []issuedKey{personal, service} {
		if key.Name != "build 雪" || key.ID <= 0 || key.CreatedAt.IsZero() || key.LastUsedAt != nil || !regexp.MustCompile(`^sb_api_[0-9a-f]{64}$`).MatchString(key.Secret) || strings.Join(key.Scopes, ",") != "api" {
			t.Fatal("incorrect API key metadata or secret format")
		}
		identityRequest(t, f, "GET", "/api/v1/apps", key.Secret, "", 200)
		identityRequest(t, f, "POST", "/auth/refresh", key.Secret, "", 401)
		identityRequest(t, f, "POST", "/auth/refresh", "", refreshJSON(key.Secret), 401)
		identityRequest(t, f, "POST", "/auth/token", "", refreshForm(key.Secret), 400)
		for _, path := range []string{identityKeys, identitySessions} {
			identityRequest(t, f, "GET", path, key.Secret, "", 403)
			identityRequest(t, f, "GET", path, "sb_api_"+console, "", 403)
		}
		for _, path := range []string{identityKeys, keys, base, account + "/trust-rules"} {
			identityRequest(t, f, "POST", path, key.Secret, valid, 403)
		}
		identityRequest(t, f, "PATCH", "/api/v1/users/me/password", key.Secret, "{}", 403)
		identityRequest(t, f, "DELETE", keys+"/1", key.Secret, "", 403)
	}
	for path, key := range map[string]issuedKey{identityKeys: personal, keys: service} {
		list := identityRequest(t, f, "GET", path, cli, "", 200)
		if strings.Contains(string(list), key.Secret) || strings.Contains(string(list), hashToken(key.Secret)) || strings.Contains(string(list), `"api_key"`) {
			t.Fatal("credential exposed in list")
		}
		field := "api_keys"
		if path == keys {
			field = "keys"
		}
		rows := identityDecode[map[string][]db.APIKey](t, list)[field]
		if len(rows) != 1 || rows[0].ID != key.ID || rows[0].LastUsedAt == nil {
			t.Fatal("incorrect key list or last use")
		}
	}
	personalPath := fmt.Sprintf("%s/%d", identityKeys, personal.ID)
	servicePath := fmt.Sprintf("%s/%d", keys, service.ID)
	identityRequest(t, f, "DELETE", personalPath, other, "", 404)
	identityRequest(t, f, "DELETE", strings.Replace(servicePath, account, another, 1), cli, "", 404)
	identityRequest(t, f, "DELETE", keys+"/2147483649", cli, "", 404)
	identityRequest(t, f, "DELETE", personalPath, console, "", 204)
	identityRequest(t, f, "DELETE", servicePath, cli, "", 204)
	for _, key := range []issuedKey{personal, service} {
		identityRequest(t, f, "GET", "/api/v1/apps", key.Secret, "", 401)
	}
}

func TestSSOSessionOrigin(t *testing.T) {
	f := newAPIFixture(t)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login/oauth/access_token":
			io.WriteString(w, `{"access_token":"sso-access"}`)
		case "/api/get-account":
			io.WriteString(w, `{"email":"owner@example.test"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	if err := f.db.SetSetting(t.Context(), "casdoor_endpoint", provider.URL); err != nil {
		t.Fatal(err)
	}
	body := identityRequest(t, f, "GET", "/auth/sso/callback?code=web", "", "", 200)
	m := regexp.MustCompile(`'shorebird_token', "([^"]+)"`).FindSubmatch(body)
	if len(m) != 2 {
		t.Fatal("missing SSO access token")
	}
	identityRequest(t, f, "POST", identityKeys, string(m[1]), `{"name":"web"}`, 201)
	state := base64.RawURLEncoding.EncodeToString([]byte("continue=https%3A%2F%2Fexample.test%2Fcallback"))
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(f.server.URL + "/auth/sso/callback?code=cli&state=" + state)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	location, err := res.Location()
	if res.StatusCode != 302 || err != nil || location.Query().Get("code") == "" {
		t.Fatal("missing SSO authorization code")
	}
	cli := identityCLI(t, f, location.Query().Get("code"))
	identityRequest(t, f, "POST", identityKeys, cli.AccessToken, `{"name":"cli"}`, 403)
}

func TestIdentityPasswordAndEmailPolicy(t *testing.T) {
	f := newAPIFixture(t)
	hash, err := auth.HashPassword("test-password")
	if err != nil {
		t.Fatal(err)
	}
	const bootstrap = "bootstrap@example.test"
	if _, err := f.db.EnsureDefaultAdmin(t.Context(), bootstrap, "bootstrap", hash); err != nil {
		t.Fatal(err)
	}
	login := identityLogin(t, f, bootstrap)
	if !login.MustChangePassword {
		t.Fatal("bootstrap login did not require password change")
	}
	identityRequest(t, f, "GET", identitySessions, login.Token, "", 403)
	identityRequest(t, f, "POST", "/auth/refresh", login.Token, "", 403)
	identityRequest(t, f, "POST", "/auth/refresh", "", refreshJSON(login.RefreshToken), 403)
	identityRequest(t, f, "GET", "/api/v1/users/me", login.Token, "", 200)
	identityRequest(t, f, "POST", "/auth/revoke", "", "token="+login.RefreshToken, 200)
	identityRequest(t, f, "GET", "/api/v1/users/me", login.Token, "", 401)
	const unverified = "unverified@example.test"
	uid, err := f.db.CreateUser(t.Context(), unverified, "unverified", hash)
	if err != nil {
		t.Fatal(err)
	}
	identityRequest(t, f, "POST", "/auth/token", "", `{"email":"unverified@example.test","password":"test-password"}`, 403)
	token, err := f.auth.GenerateToken(uid, unverified)
	if err != nil {
		t.Fatal(err)
	}
	identityRequest(t, f, "POST", "/auth/refresh", token, "", 403)
	secret := "sb_api_" + strings.Repeat("f", 64)
	if _, err := f.db.CreatePersonalKey(t.Context(), uid, db.KeyInput{Name: "unverified", TokenHash: hashToken(secret)}); err != nil {
		t.Fatal(err)
	}
	identityRequest(t, f, "GET", "/api/v1/users/me", secret, "", 403)
}

func TestIdentityStoreOutageDoesNotInvalidateCredentials(t *testing.T) {
	f := newAPIFixture(t)
	login := identityLogin(t, f, "owner@example.test")
	key := identityDecode[issuedKey](t, identityRequest(t, f, "POST", identityKeys, login.Token, `{"name":"worker"}`, 201))
	f.db.Close()
	for _, tc := range []struct{ method, path, bearer, body string }{
		{"GET", "/api/v1/users/me", key.Secret, ""},
		{"GET", "/api/v1/users/me", login.Token, ""},
		{"GET", "/api/v1/users/me", f.owner, ""},
		{"POST", "/auth/refresh", login.Token, ""},
		{"POST", "/auth/refresh", "", refreshJSON(login.RefreshToken)},
		{"POST", "/auth/token", "", refreshForm(login.RefreshToken)},
	} {
		data := identityRequest(t, f, tc.method, tc.path, tc.bearer, tc.body, 500)
		if strings.Contains(string(data), "database is closed") {
			t.Fatal("internal database error exposed")
		}
	}
}
