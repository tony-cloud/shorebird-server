package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
	"github.com/shorebird-server/internal/email/mailtest"
	"github.com/shorebird-server/internal/models"
)

const (
	cliCallback   = "http://localhost:51718/callback"
	mfaAccount    = "/auth/api/mfa"
	ownerPassword = `{"current_password":"test-password"}`
	ownerLogin    = `{"email":"owner@example.test","password":"test-password"}`
)

func mfaFixture(t *testing.T) (*apiFixture, *mailtest.Server) {
	t.Helper()
	f := newAPIFixture(t)
	mail := mailtest.New(t)
	f.server = httptest.NewServer(NewRouter(f.auth, f.db, f.objects, email.NewMailer(mail.Config), "http://localhost:8080", PatchDeliveryConfig{}))
	t.Cleanup(f.server.Close)
	return f, mail
}

func mfaMessage(t *testing.T, mail *mailtest.Server, pattern string) string {
	t.Helper()
	select {
	case msg := <-mail.Messages:
		match := regexp.MustCompile(pattern).FindStringSubmatch(msg)
		if len(match) != 2 {
			t.Fatal("missing challenge in mail")
		}
		return match[1]
	case <-time.After(3 * time.Second):
		t.Fatal("verification email was not delivered")
	}
	return ""
}

func mfaJSON(t *testing.T, f *apiFixture, path, token string, body any, want int) []byte {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return identityRequest(t, f, "POST", path, token, string(raw), want)
}

func mfaLogin(t *testing.T, f *apiFixture, methods ...string) string {
	t.Helper()
	body := identityRequest(t, f, "POST", "/auth/token", "", ownerLogin, 202)
	result := identityDecode[struct {
		MFARequired         bool `json:"mfa_required"`
		Challenge           string
		Token, RefreshToken string
		Methods             []string
	}](t, body)
	if !result.MFARequired || result.Challenge == "" || strings.Contains(string(body), "token") || !slices.Equal(result.Methods, methods) {
		t.Fatalf("expected only a sign-in challenge, methods %v", result.Methods)
	}
	return result.Challenge
}

func enrollTestEmail(t *testing.T, f *apiFixture, mail *mailtest.Server, token string) []string {
	t.Helper()
	begin := identityRequest(t, f, "POST", mfaAccount+"/email/begin", token, ownerPassword, 200)
	id := identityDecode[map[string]string](t, begin)["challenge"]
	code := mfaMessage(t, mail, `code is ([0-9]{6})`)
	other := identityLogin(t, f, "owner@example.test")
	body := mfaRequest{Challenge: id, Code: code}
	mfaJSON(t, f, mfaAccount+"/email/finish", other.Token, body, 400)
	mfaJSON(t, f, "/auth/mfa/verify", "", body, 401)
	mfaJSON(t, f, mfaAccount+"/email/finish", token, mfaRequest{Challenge: id, Code: "bad"}, 400)
	raw := mfaJSON(t, f, mfaAccount+"/email/finish", token, body, 200)
	mfaJSON(t, f, mfaAccount+"/email/finish", token, body, 400)
	codes := identityDecode[map[string][]string](t, raw)["recovery_codes"]
	state, err := f.db.GetMFA(t.Context(), f.ownerID)
	if err != nil || len(codes) != 10 || !state.EmailEnabled || strings.Contains(state.RecoveryHashesJSON, codes[0]) || !strings.Contains(state.RecoveryHashesJSON, hashToken(codes[0])) {
		t.Fatal("expected hashed recovery codes and an enabled email factor")
	}
	return codes
}

func TestMFAEnrollmentAndRecovery(t *testing.T) {
	f, mail := mfaFixture(t)
	console := identityLogin(t, f, "owner@example.test").Token
	cli := identityCLI(t, f, cliFormCode(t, f, "owner@example.test"))
	for _, token := range []string{cli.AccessToken, f.owner, "sb_api_" + console} {
		identityRequest(t, f, "GET", mfaAccount, token, "", 403)
		identityRequest(t, f, "POST", mfaAccount+"/email/begin", token, ownerPassword, 403)
	}
	identityRequest(t, f, "POST", mfaAccount+"/email/begin", console, `{"current_password":"wrong"}`, 403)
	codes := enrollTestEmail(t, f, mail, console)
	status := identityRequest(t, f, "GET", mfaAccount, console, "", 200)
	if !strings.Contains(string(status), `"recovery_codes_remaining":10`) || strings.Contains(string(status), codes[0]) {
		t.Fatal("bad recovery status")
	}
	id := mfaLogin(t, f, "email", "recovery")
	mfaJSON(t, f, "/auth/mfa/email/send", "", mfaRequest{Challenge: id}, 429)
	mfaJSON(t, f, "/auth/mfa/passkey/begin", "", mfaRequest{Challenge: id}, 403)
	req := mfaRequest{Challenge: id, Method: "recovery", Code: codes[0]}
	res := mfaJSON(t, f, "/auth/mfa/verify", "", req, 200)
	token := identityDecode[models.AuthTokenResponse](t, res).Token
	identityRequest(t, f, "GET", mfaAccount, token, "", 200)
	mfaJSON(t, f, "/auth/mfa/verify", "", req, 401)
	req.Challenge = mfaLogin(t, f, "email", "recovery")
	mfaJSON(t, f, "/auth/mfa/verify", "", req, 401)
	raw := identityRequest(t, f, "POST", mfaAccount+"/recovery/regenerate", console, ownerPassword, 200)
	newCodes := identityDecode[map[string][]string](t, raw)["recovery_codes"]
	if len(newCodes) != 10 || newCodes[0] == codes[0] {
		t.Fatal("recovery codes were not rotated")
	}
	req.Code = newCodes[0]
	mfaJSON(t, f, "/auth/mfa/verify", "", req, 401)
	req.Challenge = mfaLogin(t, f, "email", "recovery")
	req.Code = codes[1]
	mfaJSON(t, f, "/auth/mfa/verify", "", req, 401)
	identityRequest(t, f, "POST", mfaAccount+"/email/disable", console, ownerPassword, 200)
	state, err := f.db.GetMFA(t.Context(), f.ownerID)
	if err != nil || state.RecoveryHashesJSON != "[]" || state.EmailEnabled {
		t.Fatal("last factor removal must clear codes")
	}
	identityLogin(t, f, "owner@example.test")
}

func TestMFAEmailSignInAndLimits(t *testing.T) {
	f, mail := mfaFixture(t)
	if err := f.db.SaveMFA(t.Context(), f.ownerID, db.MFAState{EmailEnabled: true, PasskeysJSON: "[]", RecoveryHashesJSON: "[]"}); err != nil {
		t.Fatal(err)
	}
	first := mfaLogin(t, f, "email")
	second := mfaLogin(t, f, "email")
	mfaJSON(t, f, "/auth/mfa/email/send", "", mfaRequest{Challenge: first}, 200)
	code := mfaMessage(t, mail, `code is ([0-9]{6})`)
	mfaJSON(t, f, "/auth/mfa/email/send", "", mfaRequest{Challenge: second}, 429)
	for i := 0; i < 5; i++ {
		mfaJSON(t, f, "/auth/mfa/verify", "", mfaRequest{Challenge: second, Method: "email", Code: code}, 401)
	}
	mfaJSON(t, f, "/auth/mfa/status", "", mfaRequest{Challenge: second}, 401)
	req := mfaRequest{Challenge: first, Method: "email", Code: code}
	response := mfaJSON(t, f, "/auth/mfa/verify", "", req, 200)
	login := identityDecode[models.AuthTokenResponse](t, response)
	if login.Token == "" || login.RefreshToken == "" {
		t.Fatal("missing console credentials")
	}
	mfaJSON(t, f, "/auth/mfa/verify", "", req, 401)
	next := mfaLogin(t, f, "email")
	if err := f.db.UpdateUserPassword(t.Context(), f.ownerID, "changed"); err != nil {
		t.Fatal(err)
	}
	mfaJSON(t, f, "/auth/mfa/status", "", mfaRequest{Challenge: next}, 401)
}

func TestMFAExpiredChallenge(t *testing.T) {
	var store challengeStore
	c := &pendingChallenge{intent: signIn}
	id := store.add(httptest.NewRecorder(), c)
	c.expires = time.Now().Add(-time.Second)
	if store.acquire(id, signIn, "", true) != nil {
		t.Fatal("expired request accepted")
	}
}

func followSSO(t *testing.T, f *apiFixture, callback string, want int) *http.Response {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	begin, err := client.Get(f.server.URL + "/auth/sso/login?continue=" + url.QueryEscape(callback))
	if err != nil {
		t.Fatal(err)
	}
	begin.Body.Close()
	u, err := begin.Location()
	if err != nil || begin.StatusCode != 302 || u.Query().Get("state") == "" {
		t.Fatal("missing SSO state")
	}
	path := "/auth/sso/callback?code=provider-code&state=" + url.QueryEscape(u.Query().Get("state"))
	identityRequest(t, f, "GET", path, "", "", 400)
	res, err := client.Get(f.server.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != want {
		res.Body.Close()
		t.Fatalf("SSO callback returned %d want %d", res.StatusCode, want)
	}
	replay, err := client.Get(f.server.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	replay.Body.Close()
	if replay.StatusCode != 400 {
		t.Fatal("SSO state was reusable")
	}
	return res
}

func mockSSO(t *testing.T, f *apiFixture, profile string) string {
	t.Helper()
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login/oauth/access_token":
			io.WriteString(w, `{"access_token":"mock-token"}`)
		case "/api/get-account":
			io.WriteString(w, profile)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(provider.Close)
	for k, v := range map[string]string{"casdoor_endpoint": provider.URL, "casdoor_client_id": "test-client"} {
		if err := f.db.SetSetting(t.Context(), k, v); err != nil {
			t.Fatal(err)
		}
	}
	return provider.URL
}

func TestMFACLIAndSSOCompletion(t *testing.T) {
	f, mail := mfaFixture(t)
	console := identityLogin(t, f, "owner@example.test").Token
	codes := enrollTestEmail(t, f, mail, console)
	issuer := mockSSO(t, f, `{"id":"u-1","email":"owner@example.test","email_verified":true}`)
	for _, raw := range []string{"https://example.test/callback", "http://localhost:1234@evil.test/callback", "http://localhost:80/callback?next=x", "http://localhost:0/callback", "http://localhost:1234/other"} {
		for _, path := range []string{"/auth/login", "/auth/sso/login"} {
			identityRequest(t, f, "GET", path+"?continue="+url.QueryEscape(raw), "", "", 400)
		}
	}
	for i, mode := range []string{"cli", "sso-cli", "sso-console"} {
		var res *http.Response
		if mode == "cli" {
			client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			var err error
			res, err = client.PostForm(f.server.URL+"/auth/login?continue="+url.QueryEscape(cliCallback), url.Values{"email": {"owner@example.test"}, "password": {"test-password"}})
			if err != nil {
				t.Fatal(err)
			}
		} else {
			callback := cliCallback
			if mode == "sso-console" {
				callback = ""
			}
			res = followSSO(t, f, callback, 302)
		}
		res.Body.Close()
		u, err := res.Location()
		if err != nil || u.Path != "/" || !strings.HasPrefix(u.Fragment, "mfa=") || u.RawQuery != "" {
			t.Fatal("expected MFA before redirect or credentials")
		}
		if mode == "sso-cli" {
			if _, err := f.db.GetSSOUserID(t.Context(), issuer, "u-1"); !db.NoRow(err) {
				t.Fatal("linked before MFA")
			}
		}
		id := strings.TrimPrefix(u.Fragment, "mfa=")
		mfaJSON(t, f, "/auth/mfa/status", "", mfaRequest{Challenge: id}, 200)
		raw := mfaJSON(t, f, "/auth/mfa/verify", "", mfaRequest{Challenge: id, Method: "recovery", Code: codes[i]}, 200)
		if mode == "sso-console" {
			login := identityDecode[models.AuthTokenResponse](t, raw)
			if login.RefreshToken != "" {
				t.Fatal("SSO sign-in unexpectedly created a refresh token")
			}
			identityRequest(t, f, "GET", mfaAccount, login.Token, "", 200)
		} else {
			result := identityDecode[map[string]string](t, raw)
			if len(result) != 1 || !strings.HasPrefix(result["redirect_url"], cliCallback+"?code=") {
				t.Fatal("wrong CLI result")
			}
			code := strings.TrimPrefix(result["redirect_url"], cliCallback+"?code=")
			cli := identityCLI(t, f, code)
			identityRequest(t, f, "GET", mfaAccount, cli.AccessToken, "", 403)
			identityRequest(t, f, "POST", "/auth/token", "", "grant_type=authorization_code&code="+code, 400)
		}
	}
}

func TestMFARegistrationAndVerification(t *testing.T) {
	f, mail := mfaFixture(t)
	settings := identityDecode[map[string]bool](t, identityRequest(t, f, "GET", "/auth/public-settings", "", "", 200))
	if !settings["bootstrap_empty_only"] {
		t.Fatal("missing empty-database bootstrap capability")
	}
	if settings["registration_enabled"] || settings["sso_registration_enabled"] {
		t.Fatal("registration defaults must be off")
	}
	const register = `{"email":"new@example.test","password":"password","name":"New"}`
	identityRequest(t, f, "POST", "/auth/register", "", register, 403)
	if err := f.db.SetSetting(t.Context(), "registration_enabled", "true"); err != nil {
		t.Fatal(err)
	}
	identityRequest(t, f, "POST", "/auth/register", "", register, 201)
	identityRequest(t, f, "POST", "/auth/token", "", register, 403)
	verify := mfaMessage(t, mail, `http://localhost:8080/dashboard#verify=([A-Za-z0-9_-]+)`)
	body := fmt.Sprintf(`{"token":%q}`, verify)
	identityRequest(t, f, "POST", "/auth/email/confirm", "", body, 200)
	identityRequest(t, f, "POST", "/auth/email/confirm", "", body, 400)
	identityRequest(t, f, "POST", "/auth/token", "", register, 200)
}

func TestMFASSOProviderAndLocalVerification(t *testing.T) {
	f, mail := mfaFixture(t)
	issuer := mockSSO(t, f, `{"id":"someone","email":"owner@example.test"}`)
	followSSO(t, f, "", 403).Body.Close()
	if _, err := f.db.GetSSOUserID(t.Context(), issuer, "someone"); !db.NoRow(err) {
		t.Fatal("unverified provider linkage")
	}
	issuer = mockSSO(t, f, `{"id":"new","email":"new@example.test","email_verified":true}`)
	followSSO(t, f, "", 403).Body.Close()
	if _, err := f.db.GetUserByEmail(t.Context(), "new@example.test"); !db.NoRow(err) {
		t.Fatal("SSO registration enabled by default")
	}
	if err := f.db.SetSetting(t.Context(), "sso_registration_enabled", "true"); err != nil {
		t.Fatal(err)
	}
	followSSO(t, f, "", 403).Body.Close()
	user, err := f.db.GetUserByEmail(t.Context(), "new@example.test")
	if err != nil || user.EmailVerified {
		t.Fatal("SSO registration must be locally unverified")
	}
	followSSO(t, f, "", 403).Body.Close()
	token := mfaMessage(t, mail, `/dashboard#verify=([A-Za-z0-9_-]+)`)
	mfaJSON(t, f, "/auth/email/confirm", "", map[string]string{"token": token}, 200)
	followSSO(t, f, "", 200).Body.Close()
	if uid, err := f.db.GetSSOUserID(t.Context(), issuer, "new"); err != nil || uid != user.ID {
		t.Fatal("SSO subject was not linked")
	}
}

func cliFormCode(t *testing.T, f *apiFixture, address string) string {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.PostForm(f.server.URL+"/auth/login?continue="+url.QueryEscape(cliCallback), url.Values{"email": {address}, "password": {"test-password"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	u, err := res.Location()
	if err != nil || res.StatusCode != 302 || !strings.HasPrefix(u.String(), cliCallback+"?code=") || u.Query().Get("code") == "" {
		t.Fatal("expected a CLI authorization code")
	}
	return u.Query().Get("code")
}

func TestMFAConcurrentRecoveryCode(t *testing.T) {
	f, mail := mfaFixture(t)
	console := identityLogin(t, f, "owner@example.test")
	codes := enrollTestEmail(t, f, mail, console.Token)
	first := mfaLogin(t, f, "email", "recovery")
	second := mfaLogin(t, f, "email", "recovery")
	results := make(chan int, 2)
	start := make(chan struct{})
	for _, id := range []string{first, second} {
		go func() {
			<-start
			raw, _ := json.Marshal(mfaRequest{Challenge: id, Method: "recovery", Code: codes[0]})
			res, err := f.server.Client().Post(f.server.URL+"/auth/mfa/verify", "application/json", strings.NewReader(string(raw)))
			if err != nil {
				results <- 0
				return
			}
			res.Body.Close()
			results <- res.StatusCode
		}()
	}
	close(start)
	statuses := []int{<-results, <-results}
	slices.Sort(statuses)
	if statuses[0] != 200 || (statuses[1] != 401 && statuses[1] != 409) {
		t.Fatalf("concurrent recovery returned %v", statuses)
	}
	state, err := f.db.GetMFA(t.Context(), f.ownerID)
	if err != nil || strings.Contains(state.RecoveryHashesJSON, hashToken(codes[0])) {
		t.Fatal("recovery code survived consumption")
	}
}
