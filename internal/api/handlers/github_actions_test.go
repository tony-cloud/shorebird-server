package handlers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
)

const (
	actionsOrigin     = "https://ci.example"
	testActionsIssuer = "https://token.actions.githubusercontent.com"
	testWorkflow      = ".github/workflows/release@v2.yml"
)

type actionsProvider struct {
	key         *rsa.PrivateKey
	verifier    *auth.GitHubActionsVerifier
	calls       int
	unavailable bool
}

func newActionsProvider(t *testing.T) *actionsProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &actionsProvider{key: key}
	body, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "key"}}})
	if err != nil {
		t.Fatal(err)
	}
	p.verifier, err = auth.NewGitHubActionsVerifier("https://CI.example:443/", directoryTransport(func(r *http.Request) (*http.Response, error) {
		p.calls++
		if r.URL.String() != testActionsIssuer+"/.well-known/jwks" || r.Method != "GET" {
			t.Fatal("unexpected key URL")
		}
		if p.unavailable {
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("PRIVATE provider response"))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func jobClaims() jwt.MapClaims {
	now := time.Now().Unix()
	return jwt.MapClaims{
		"iss": testActionsIssuer, "aud": actionsOrigin + "/auth", "iat": now, "nbf": now - 300, "exp": now + 300,
		"sub": "PRIVATE subject", "jti": "PRIVATE token id",
		"repository": "Example/Apps", "repository_owner": "example", "repository_owner_id": "42",
		"workflow_ref":     "Example/Apps/.github/workflows/caller.yml@refs/heads/main",
		"job_workflow_ref": "example/apps/" + testWorkflow + "@refs/tags/v1@ci",
		"ref":              "refs/heads/main", "environment": "PRODUCTION",
	}
}

func signJob(t *testing.T, claims jwt.MapClaims, kid any, key any, method jwt.SigningMethod) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = kid
	token.Header["jku"] = "https://untrusted.example/keys"
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func actionsForm(raw string, org int) url.Values {
	return url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:id_token"},
		"subject_token":      {raw}, "audience": {fmt.Sprintf("urn:shorebird:project:%d", org)},
	}
}

func exchangeRequest(t *testing.T, r http.Handler, query, body string, status int, code string) string {
	t.Helper()
	req := httptest.NewRequest("POST", "/auth/token"+query, strings.NewReader(body))
	req.Host = "spoof.example"
	req.Header.Set("X-Forwarded-Host", req.Host)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var obj map[string]any
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &obj) != nil {
		t.Fatalf("exchange returned status %d, expected %d and uncacheable JSON", w.Code, status)
	}
	if status == 200 {
		token, _ := obj["access_token"].(string)
		if len(obj) != 4 || obj["token_type"] != "Bearer" || obj["issued_token_type"] != "urn:ietf:params:oauth:token-type:access_token" ||
			obj["expires_in"] != float64(900) || !regexp.MustCompile(`^sb_oidc_[a-f0-9]{64}$`).MatchString(token) {
			t.Fatal("unexpected exchange response")
		}
		return token
	}
	description, _ := obj["error_description"].(string)
	if len(obj) != 2 || obj["error"] != code || description == "" || strings.Contains(description, "PRIVATE") || len(description) > 100 {
		t.Fatalf("expected a redacted %s response", code)
	}
	return ""
}

type actionsExchangeStore struct {
	db.Store
	last db.GitHubActionsExchange
	fail bool
}

func (s *actionsExchangeStore) ExchangeGitHubActions(_ context.Context, in db.GitHubActionsExchange) error {
	s.last = in
	if s.fail {
		return errors.New("PRIVATE database error " + in.TokenHash)
	}
	return nil
}

func actionsRouter(store db.Store, verifier *auth.GitHubActionsVerifier) http.Handler {
	return NewRouterWithOptions(auth.NewService("secret", time.Hour), store, nil, nil, actionsOrigin, PatchDeliveryConfig{}, RouterOptions{GitHubActions: verifier})
}

func TestGitHubActionsForm(t *testing.T) {
	p := newActionsProvider(t)
	store := &actionsExchangeStore{}
	r := actionsRouter(store, p.verifier)
	raw := signJob(t, jobClaims(), "key", p.key, jwt.SigningMethodRS256)
	form := actionsForm(raw, 1)
	body := form.Encode()
	exchangeRequest(t, actionsRouter(store, nil), "", body, 400, "unsupported_grant_type")
	exchangeRequest(t, r, "?"+body, "", 400, "invalid_request")
	exchangeRequest(t, r, "?subject_token=PRIVATE", body, 400, "invalid_request")
	for k := range form {
		exchangeRequest(t, r, "", body+"&"+k+"=duplicate", 400, "invalid_request")
		incomplete := actionsForm(raw, 1)
		incomplete.Del(k)
		exchangeRequest(t, r, "", incomplete.Encode(), 400, "invalid_request")
	}
	for _, invalid := range []string{
		body + "&client_id=unexpected", body + "&bad=%gg", "grant_type=refresh_token&" + body,
		strings.Replace(body, "id_token", "access_token", 1), actionsForm("", 1).Encode(),
		actionsForm(strings.Repeat("x", auth.MaxTokenLength+1), 1).Encode(), body + strings.Repeat("x", 16<<10),
	} {
		exchangeRequest(t, r, "", invalid, 400, "invalid_request")
	}
	for _, id := range []string{"0", "-1", "+1", " 1", "2147483648", "01a", "1.0", ""} {
		form.Set("audience", "urn:shorebird:project:"+id)
		exchangeRequest(t, r, "", form.Encode(), 400, "invalid_target")
	}
	if p.calls != 0 {
		t.Fatal("invalid or disabled request fetched keys")
	}
	p.unavailable = true
	exchangeRequest(t, r, "", body, 503, "temporarily_unavailable")
	p = newActionsProvider(t)
	r = actionsRouter(store, p.verifier)
	store.fail = true
	exchangeRequest(t, r, "", actionsForm(signJob(t, jobClaims(), "key", p.key, jwt.SigningMethodRS256), 1).Encode(), 500, "server_error")
}

func TestGitHubActionsClaims(t *testing.T) {
	p := newActionsProvider(t)
	store := &actionsExchangeStore{}
	r := actionsRouter(store, p.verifier)
	reject := func(raw string) {
		t.Helper()
		exchangeRequest(t, r, "", actionsForm(raw, 7).Encode(), 400, "invalid_request")
	}
	for _, name := range []string{"iss", "aud", "jti", "sub", "iat", "exp", "nbf", "repository", "repository_owner_id", "job_workflow_ref", "ref"} {
		claims := jobClaims()
		delete(claims, name)
		reject(signJob(t, claims, "key", p.key, jwt.SigningMethodRS256))
	}
	now := time.Now().Unix()
	for name, values := range map[string][]any{
		"iss": {testActionsIssuer + "/"}, "aud": {"https://spoof.example/auth", []string{actionsOrigin + "/auth", "another"}, actionsOrigin + "/auth/"},
		"exp": {now - 1, now + 1000, fmt.Sprint(now + 100), nil}, "iat": {now + 60, now - 1000}, "nbf": {now + 60},
		"jti": {" ", strings.Repeat("t", 257)}, "sub": {"", false},
		"repository": {"example", "example/apps/more", "example/.."}, "repository_owner": {"other", nil},
		"repository_owner_id": {42, "+42", "0", "9223372036854775808"},
		"environment":         {nil, " production", "", true}, "ref": {"main", "refs/heads/*", "refs/heads/../evil", "refs/heads/a b"},
		"job_workflow_ref": {
			"other/Apps/" + testWorkflow + "@refs/heads/main", "Example/other/" + testWorkflow + "@refs/heads/main",
			"Example/Apps/.github/workflows/sub/file.yml@refs/heads/main",
			"Example/Apps/.github/workflows/../file.yml@refs/heads/main",
			"Example/Apps/.github/workflows/file.yml@other.yaml@refs/heads/main",
			"Example/Apps/" + testWorkflow + "@", "Example/Apps/" + testWorkflow + "@main",
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, value := range values {
				claims := jobClaims()
				claims[name] = value
				exchangeRequest(t, r, "", actionsForm(signJob(t, claims, "key", p.key, jwt.SigningMethodRS256), 7).Encode(), 400, "invalid_request")
			}
		})
	}
	for _, kid := range []any{"", nil, 42, strings.Repeat("x", 257)} {
		reject(signJob(t, jobClaims(), kid, p.key, jwt.SigningMethodRS256))
	}
	reject(signJob(t, jobClaims(), "key", []byte("secret"), jwt.SigningMethodHS256))
	reject(signJob(t, jobClaims(), "key", newActionsProvider(t).key, jwt.SigningMethodRS256))
	if p.calls != 1 {
		t.Fatal("known key triggered extra requests")
	}
	reject(signJob(t, jobClaims(), "unknown", p.key, jwt.SigningMethodRS256))
	reject(signJob(t, jobClaims(), "another", p.key, jwt.SigningMethodRS256))
	if p.calls != 2 || store.last.TokenHash != "" {
		t.Fatal("unexpected refresh or store call")
	}
	claims := jobClaims()
	claims["aud"] = []string{actionsOrigin + "/auth"}
	claims["job_workflow_ref"] = "Example/Apps/" + testWorkflow + "@" + strings.Repeat("a", 40)
	delete(claims, "environment")
	delete(claims, "repository_owner")
	bearer := exchangeRequest(t, r, "", actionsForm(signJob(t, claims, "key", p.key, jwt.SigningMethodRS256), 7).Encode(), 200, "")
	in := store.last
	if in.OrganizationID != 7 || in.Audience != actionsOrigin+"/auth" || in.OwnerID != 42 || in.Workflow != testWorkflow ||
		in.Ref != "refs/heads/main" || in.Environment != "" || in.TokenHash != auth.TokenHash(bearer) ||
		in.ReplayHash != auth.TokenHash(testActionsIssuer+"\x00PRIVATE token id") {
		t.Fatal("incorrect job or token digests")
	}
}

func TestGitHubActionsServiceAccess(t *testing.T) {
	f := newAPIFixture(t)
	creator := f.serviceCreator(t)
	account := f.issueServiceCredential(t, creator, "developer")
	org := f.app.OrganizationID
	other, err := f.db.CreateOrganization(t.Context(), "Other", "team")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.AddUserToOrganization(t.Context(), f.ownerID, other, "admin"); err != nil {
		t.Fatal(err)
	}
	environment, ref := "production", "refs/heads/main"
	rule, err := f.db.ServiceAccounts(t.Context(), db.ServiceQuery{
		Actor: f.ownerID, Organization: org, Account: account.id, Action: "create_rule",
		Rule: db.GithubRule{Owner: "example", OwnerID: 42, Repository: "apps", Workflow: testWorkflow, Environment: &environment, Ref: &ref},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := newActionsProvider(t)
	r := NewRouterWithOptions(f.auth, f.db, f.objects, nil, actionsOrigin, PatchDeliveryConfig{}, RouterOptions{GitHubActions: p.verifier})
	claims := jobClaims()
	claims["ref"] = "refs/tags/v1@ci"
	exchangeRequest(t, r, "", actionsForm(signJob(t, claims, "key", p.key, jwt.SigningMethodRS256), org).Encode(), 400, "invalid_request")
	raw := signJob(t, jobClaims(), "key", p.key, jwt.SigningMethodRS256)
	exchangeRequest(t, r, "", actionsForm(raw, other).Encode(), 400, "invalid_request")
	body := actionsForm(raw, org).Encode()
	token := exchangeRequest(t, r, "", body, 200, "")
	exchangeRequest(t, r, "", body, 400, "invalid_request")

	app := "/api/v1/apps/" + f.app.ID.String()
	// The default router shares the same database with OIDC disabled.
	f.appRequest(t, "GET", app, token, "", 401)
	f.server = httptest.NewServer(r)
	t.Cleanup(f.server.Close)
	f.appRequest(t, "GET", app, raw, "", 401)
	f.appRequest(t, "GET", app, "sb_api_"+token, "", 401)
	f.appRequest(t, "GET", app, token, "", 200)
	f.appRequest(t, "GET", fmt.Sprintf("/api/v1/organizations/%d/apps", other), token, "", 403)
	for _, path := range []string{"/api/v1/users/me", "/api/v1/admin/users", "/auth/api/sessions", "/auth/api/api-keys", account.path + "/keys"} {
		f.appRequest(t, "GET", path, token, "", 403)
	}
	f.appRequest(t, "POST", account.path+"/keys", token, `{"name":"new"}`, 403)
	f.appRequest(t, "POST", account.path+"/trust-rules", token, "{}", 403)
	f.appRequest(t, "PATCH", app, token, `{"name":"denied"}`, 403)
	f.appRequest(t, "POST", "/auth/refresh", token, "{}", 401)
	f.appRequest(t, "POST", "/auth/refresh", "", fmt.Sprintf(`{"refresh_token":%q}`, token), 401)
	if status, _ := f.request(t, "POST", "/auth/token", "", "application/x-www-form-urlencoded", "grant_type=refresh_token&refresh_token="+token); status != 400 {
		t.Fatalf("OAuth refresh returned %d", status)
	}
	f.appRequest(t, "POST", app+"/channels", token, `{"name":"beta"}`, 201)
	f.appRequest(t, "PATCH", account.path, creator, `{"role":"viewer"}`, 200)
	f.appRequest(t, "POST", app+"/channels", token, `{"name":"alpha"}`, 403)
	f.appRequest(t, "GET", app, token, "", 200)
	f.appRequest(t, "DELETE", fmt.Sprintf("%s/trust-rules/%d", account.path, rule.Body["id"]), creator, "", 204)
	f.appRequest(t, "GET", app, token, "", 401)
	f.appRequest(t, "GET", app, account.token, "", 200)
}
