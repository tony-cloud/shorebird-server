package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
	"github.com/shorebird-server/internal/models"
)

// ---- OAuth auth code store ----

type authCodeStore struct {
	mu    sync.Mutex
	codes map[string]authCodeEntry
}

type authCodeEntry struct {
	email           string
	version         int64
	userID          int
	passwordBinding string
	expiresAt       time.Time
}

var globalCodeStore = &authCodeStore{codes: make(map[string]authCodeEntry)}

func (s *authCodeStore) issue(user *db.UserRow, version int64) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	code := generateCode()
	s.codes[code] = authCodeEntry{email: user.Email, userID: user.ID, version: version,
		passwordBinding: hashToken(user.PasswordHash), expiresAt: time.Now().Add(5 * time.Minute)}
	for c, e := range s.codes {
		if time.Now().After(e.expiresAt) {
			delete(s.codes, c)
		}
	}
	return code
}

func (s *authCodeStore) validate(code string) (authCodeEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.codes[code]
	if !ok || time.Now().After(entry.expiresAt) {
		delete(s.codes, code)
		return authCodeEntry{}, false
	}
	delete(s.codes, code)
	return entry, true
}

func generateCode() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ---- OAuth token response ----

type oauthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
}

// ---- AuthHandler ----

type AuthHandler struct {
	GitHubActions *auth.GitHubActionsVerifier
	DB            db.Store
	AuthService   *auth.Service
	Mailer        *email.Mailer
	BaseURL       string
	challenges    challengeStore
	ssoStates     challengeStore
	reauth        reauthLimiter
	loginLocks    [64]sync.RWMutex
}

type casdoorProfile struct {
	Email         string
	Name          string
	Subject       string
	EmailVerified bool
}

// LoginPage handles GET /auth/login — OAuth HTML login form.
func (h *AuthHandler) LoginPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	continueURL := r.URL.Query().Get("continue")
	if !validCLICallback(continueURL) {
		respondError(w, http.StatusBadRequest, "Invalid CLI callback", nil)
		return
	}

	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		email := r.PostFormValue("email")
		password := r.PostFormValue("password")
		if email == "" || password == "" {
			serveLoginHTML(w, continueURL, "Email and password are required.", h.ssoEnabled(r))
			return
		}
		user, err := h.DB.GetUserByEmail(r.Context(), email)
		if err != nil || auth.CheckPassword(user.PasswordHash, password) != nil {
			serveLoginHTML(w, continueURL, "Invalid email or password.", h.ssoEnabled(r))
			return
		}
		if !user.EmailVerified {
			serveLoginHTML(w, continueURL, "Verify your email address before signing in.", h.ssoEnabled(r))
			return
		}
		h.beginSignIn(w, r, user, loginTarget{browser: true, callback: continueURL})
		return
	}

	serveLoginHTML(w, continueURL, "", h.ssoEnabled(r))
}

// Login handles POST /auth/token — supports OAuth form-encoded + JSON body.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	ct := r.Header.Get("Content-Type")

	// --- OAuth 2.0 form-encoded ---
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			invalidExchange(w)
			return
		}
		grantType := r.PostForm.Get("grant_type")
		if grantType == exchangeGrant {
			h.exchangeGitHubActions(w, r)
			return
		}
		if isExchangeRequest(r) {
			invalidExchange(w)
			return
		}

		switch grantType {
		case "authorization_code":
			code := r.PostForm.Get("code")
			if code == "" {
				respondError(w, http.StatusBadRequest, "Missing code parameter", nil)
				return
			}
			entry, valid := globalCodeStore.validate(code)
			if !valid {
				respondError(w, http.StatusBadRequest, "Invalid or expired authorization code", strPtr("Request a new code from /auth/login"))
				return
			}
			lock := h.loginLock(entry.userID)
			lock.RLock()
			defer lock.RUnlock()
			user, err := h.DB.GetUserByID(r.Context(), entry.userID)
			if db.NoRow(err) {
				respondError(w, http.StatusBadRequest, "Account settings changed. Restart CLI sign-in.", nil)
				return
			}
			if err != nil {
				respondError(w, http.StatusInternalServerError, "User not found", nil)
				return
			}
			if !user.EmailVerified {
				respondError(w, http.StatusForbidden, "Email verification required", strPtr("Verify your email address before signing in."))
				return
			}
			state, ok := h.loadFactors(w, r, user.ID)
			if !ok {
				return
			}
			if entry.version != state.Version || entry.userID != user.ID || entry.email != user.Email || entry.passwordBinding != hashToken(user.PasswordHash) {
				respondError(w, http.StatusBadRequest, "Account settings changed. Restart CLI sign-in.", nil)
				return
			}
			h.issueCredentials(w, r, user, nil, "cli", "", true)

		case "refresh_token":
			h.rotateRefresh(w, r, r.PostForm.Get("refresh_token"), true)

		default:
			respondError(w, http.StatusBadRequest, "Unsupported grant_type", nil)
		}
		return
	}

	// --- JSON body login (Web UI + direct API) ---
	var req models.AuthTokenRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}

	user, err := h.DB.GetUserByEmail(r.Context(), req.Email)
	if err != nil {
		respondError(w, http.StatusUnauthorized, "Invalid email or password", nil)
		return
	}

	if err := auth.CheckPassword(user.PasswordHash, req.Password); err != nil {
		respondError(w, http.StatusUnauthorized, "Invalid email or password", nil)
		return
	}
	h.beginSignIn(w, r, user, loginTarget{})
}

// Register handles POST /auth/register
func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	if !h.boolSetting(r, "registration_enabled", false) {
		respondError(w, http.StatusForbidden, "Registration is disabled", nil)
		return
	}
	if h.boolSetting(r, "sso_only_registration", false) {
		respondError(w, http.StatusForbidden, "Password registration is disabled", strPtr("Use SSO to create an account."))
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Name     string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}

	address, ok := email.NormalizeAddress(req.Email)
	if !ok || len(req.Password) < 6 || len(req.Password) > 72 {
		respondError(w, http.StatusBadRequest, "Enter a valid email and a password of 6 to 72 bytes.", nil)
		return
	}
	req.Email = address
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = address
	}
	if !h.Mailer.Configured(r.Context()) {
		respondError(w, http.StatusServiceUnavailable, "Email verification is unavailable. Contact the administrator.", nil)
		return
	}
	passwordHash, err := auth.HashPassword(req.Password)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to hash password", nil)
		return
	}

	userID, err := h.DB.CreateUser(r.Context(), req.Email, req.Name, passwordHash)
	if err != nil {
		respondError(w, http.StatusConflict, "User already exists", nil)
		return
	}

	orgID, err := h.DB.CreateOrganization(r.Context(), req.Name+"'s Org", "team")
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to create organization", nil)
		return
	}

	if err := h.DB.AddUserToOrganization(r.Context(), userID, orgID, "admin"); err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to add user to organization", nil)
		return
	}

	if err := h.sendVerificationEmail(r, userID, req.Email); err != nil {
		respondError(w, http.StatusInternalServerError, "Could not send verification email. Request another link before signing in.", nil)
		return
	}

	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"email":   req.Email,
		"message": "Account created. Check your email to verify the account before signing in.",
	})
}

func (h *AuthHandler) PublicSettings(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"bootstrap_empty_only":     true,
		"registration_enabled":     h.boolSetting(r, "registration_enabled", false),
		"sso_registration_enabled": h.boolSetting(r, "sso_registration_enabled", false),
		"sso_only_registration":    h.boolSetting(r, "sso_only_registration", false),
		"sso_enabled":              h.ssoEnabled(r),
	})
}

func (h *AuthHandler) RequestVerificationEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}
	user, err := h.DB.GetUserByEmail(r.Context(), req.Email)
	if err == nil && !user.EmailVerified {
		_ = h.sendVerificationEmail(r, user.ID, user.Email)
	}
	respondJSON(w, http.StatusOK, map[string]string{"message": "If the account exists, a verification email has been sent."})
}

func (h *AuthHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if r.Method == http.MethodPost {
		var req struct {
			Token string `json:"token"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if decodeJSON(r, &req) != nil {
			respondError(w, http.StatusBadRequest, "Invalid request body", nil)
			return
		}
		token = req.Token
	}
	if token == "" {
		respondError(w, http.StatusBadRequest, "Missing token", nil)
		return
	}
	if err := h.DB.VerifyEmailWithToken(r.Context(), hashToken(token)); db.NoRow(err) {
		respondError(w, http.StatusBadRequest, "Invalid or expired verification token", nil)
		return
	} else if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to verify email", nil)
		return
	}
	if r.Method == http.MethodPost {
		respondJSON(w, http.StatusOK, map[string]string{"message": "Email verified. You can sign in now."})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, `<html><body><p>Email verified. You can close this page and sign in.</p></body></html>`)
}

func (h *AuthHandler) RequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}
	if user, err := h.DB.GetUserByEmail(r.Context(), req.Email); err == nil {
		token := generateURLToken()
		if err := h.DB.CreateEmailToken(r.Context(), user.ID, user.Email, hashToken(token), "password_reset", time.Now().Add(time.Hour)); err == nil {
			resetURL := fmt.Sprintf("%s/auth/password-reset?token=%s", h.publicBaseURL(r), url.QueryEscape(token))
			_ = h.Mailer.SendContext(r.Context(), user.Email, "Reset your Shorebird password", "Use this link to reset your password:\n\n"+resetURL+"\n\nThis link expires in 1 hour.")
		}
	}
	respondJSON(w, http.StatusOK, map[string]string{"message": "If the account exists, a password reset email has been sent."})
}

func (h *AuthHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}
	if req.Token == "" || len(req.Password) < 6 || len(req.Password) > 72 {
		respondError(w, http.StatusBadRequest, "Use a valid reset link and a password of 6 to 72 bytes.", nil)
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to hash password", nil)
		return
	}
	if err := h.DB.ResetPasswordWithToken(r.Context(), hashToken(req.Token), hash); db.NoRow(err) {
		respondError(w, http.StatusBadRequest, "Invalid or expired reset token", nil)
		return
	} else if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to update password", nil)
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"message": "Password updated"})
}

const passwordToggleScript = `<script>
for (const button of document.querySelectorAll('button[aria-controls]')) {
  const field = document.getElementById(button.getAttribute('aria-controls'));
  button.addEventListener('click', () => {
    const show = field.type === 'password';
    field.type = show ? 'text' : 'password';
    button.textContent = show ? 'Hide' : 'Show';
    button.setAttribute('aria-label', button.textContent + ' ' + field.labels[0].textContent.toLowerCase());
  });
}
</script>`

const passwordFieldStyle = `.password-field{display:flex;align-items:center;gap:8px}.password-field input{min-width:0;flex:1}.password-field button{padding:10px 12px;background:#ecfeff;color:#155e75;border:1px solid #a5f3fc;border-radius:8px;font-weight:600;cursor:pointer}`

func (h *AuthHandler) PasswordResetPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Reset password</title>
<style>*{box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f8fafc;display:flex;align-items:center;justify-content:center;min-height:100vh}.card{background:white;border:1px solid #e2e8f0;border-radius:16px;padding:32px;width:100%%;max-width:420px}label{display:block;font-size:13px;font-weight:600;color:#475569;margin:14px 0 5px}input{width:100%%;padding:10px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px}button[type=submit]{margin-top:18px;width:100%%;padding:12px;border:0;border-radius:8px;background:#0e7490;color:white;font-weight:600;cursor:pointer}.msg{font-size:14px;margin-top:14px}#mismatch{color:#b91c1c}%s</style></head>
<body><div class="card"><h2>Reset password</h2>
<form id="reset"><input type="hidden" id="token" value="%s">
<label for="password">New password</label>
<div class="password-field"><input type="password" id="password" autocomplete="new-password" minlength="6" required><button type="button" aria-controls="password" aria-label="Show new password">Show</button></div>
<label for="confirm">Confirm new password</label>
<div class="password-field"><input type="password" id="confirm" autocomplete="new-password" aria-describedby="mismatch" required><button type="button" aria-controls="confirm" aria-label="Show confirm new password">Show</button></div>
<div class="msg" id="mismatch" role="alert"></div>
<button type="submit">Update password</button></form><div class="msg" id="msg" role="status"></div></div>
%s
<script>
const form = document.getElementById('reset');
const password = document.getElementById('password');
const confirmation = document.getElementById('confirm');
const msg = document.getElementById('msg');
const submit = form.querySelector('button[type=submit]');
function matches() {
  const mismatch = confirmation.value !== '' && password.value !== confirmation.value;
  document.getElementById('mismatch').textContent = mismatch ? 'Passwords do not match.' : '';
  confirmation.setAttribute('aria-invalid', String(mismatch));
  return password.value === confirmation.value;
}
form.addEventListener('input', matches);
form.addEventListener('submit', async event => {
  event.preventDefault();
  if (!matches()) { confirmation.focus(); return; }
  submit.disabled = true;
  msg.textContent = '';
  try {
    const res = await fetch('/auth/password-reset', {method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({token:document.getElementById('token').value, password:password.value})});
    if (res.ok) {
      form.reset();
      form.hidden = true;
      msg.textContent = 'Password updated. You can sign in now.';
    } else {
      const data = await res.json().catch(() => ({}));
      msg.textContent = data.message || 'Could not update the password. Try again.';
    }
  } catch {
    msg.textContent = 'Could not reach the server. Try again.';
  } finally {
    submit.disabled = false;
  }
});
</script></body></html>`, passwordFieldStyle, html.EscapeString(token), passwordToggleScript)
}

func (h *AuthHandler) sendVerificationEmail(r *http.Request, userID int, userEmail string) error {
	token := generateURLToken()
	if err := h.DB.CreateEmailToken(r.Context(), userID, userEmail, hashToken(token), "email_verification", time.Now().Add(24*time.Hour)); err != nil {
		return err
	}
	verifyURL := fmt.Sprintf("%s/dashboard#verify=%s", h.publicBaseURL(r), url.QueryEscape(token))
	return h.Mailer.SendContext(r.Context(), userEmail, "Verify your Shorebird account", "Use this link to verify your account:\n\n"+verifyURL+"\n\nThis link expires in 24 hours.")
}

func (h *AuthHandler) boolSetting(r *http.Request, key string, defaultValue bool) bool {
	value, err := h.DB.GetSetting(r.Context(), key)
	if err != nil {
		return defaultValue
	}
	return strings.EqualFold(value, "true") || value == "1" || strings.EqualFold(value, "yes")
}

func (h *AuthHandler) ssoEnabled(r *http.Request) bool {
	settings, err := h.DB.ListSettings(r.Context())
	if err != nil {
		return false
	}
	return settings["casdoor_endpoint"] != "" && settings["casdoor_client_id"] != ""
}

func (h *AuthHandler) publicBaseURL(r *http.Request) string {
	if h.BaseURL != "" {
		return strings.TrimRight(h.BaseURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func generateURLToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(token string) string {
	return auth.TokenHash(token)
}

func (h *AuthHandler) exchangeCasdoorProfile(r *http.Request, code string, settings map[string]string) (*casdoorProfile, error) {
	endpoint := strings.TrimRight(settings["casdoor_endpoint"], "/")
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", settings["casdoor_client_id"])
	form.Set("client_secret", settings["casdoor_client_secret"])
	form.Set("code", code)
	form.Set("redirect_uri", h.publicBaseURL(r)+"/auth/sso/callback")
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	post, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint+"/api/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(post)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("token exchange failed")
	}
	var tokenResp map[string]interface{}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokenResp); err != nil {
		return nil, err
	}
	accessToken, _ := tokenResp["access_token"].(string)
	if accessToken == "" {
		return nil, fmt.Errorf("SSO token response missing access_token")
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpoint+"/api/get-account", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	acctResp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer acctResp.Body.Close()
	if acctResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("account lookup failed")
	}
	var account map[string]interface{}
	if err := json.NewDecoder(io.LimitReader(acctResp.Body, 1<<20)).Decode(&account); err != nil {
		return nil, err
	}
	data, _ := account["data"].(map[string]interface{})
	if data == nil {
		data = account
	}
	profile := &casdoorProfile{}
	address, _ := data["email"].(string)
	if _, ok := email.NormalizeAddress(address); ok {
		profile.Email = strings.TrimSpace(address)
	}
	profile.Subject, _ = data["sub"].(string)
	if profile.Subject == "" {
		profile.Subject, _ = data["id"].(string)
	}
	if strings.TrimSpace(profile.Subject) == "" {
		return nil, fmt.Errorf("SSO profile missing subject")
	}
	proof, ok := data["email_verified"]
	if !ok {
		proof = data["emailVerified"]
	}
	profile.EmailVerified, _ = proof.(bool)
	profile.Name, _ = data["displayName"].(string)
	if profile.Name == "" {
		profile.Name, _ = data["name"].(string)
	}
	if profile.Name == "" {
		profile.Name = profile.Email
	}
	return profile, nil
}

// ---- HTML login page ----

func serveLoginHTML(w http.ResponseWriter, continueURL, errorMsg string, ssoEnabled bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	errorHTML := ""
	if errorMsg != "" {
		errorHTML = fmt.Sprintf(`<div class="error">%s</div>`, errorMsg)
	}
	ssoHTML := ""
	if ssoEnabled {
		ssoHTML = fmt.Sprintf(`<a class="btn secondary" href="/auth/sso/login?continue=%s">Sign in with Casdoor</a>`, url.QueryEscape(continueURL))
	}
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Shorebird Login</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f8fafc;display:flex;align-items:center;justify-content:center;min-height:100vh}
  .card{background:#fff;border-radius:12px;box-shadow:0 4px 6px rgba(0,0,0,.07),0 2px 4px rgba(0,0,0,.06);padding:40px;width:100%%;max-width:400px}
  .card h1{font-size:24px;font-weight:700;text-align:center;margin-bottom:4px}
  .card .st{color:#64748b;text-align:center;font-size:14px;margin-bottom:24px}
  .fg{margin-bottom:16px}
  .fg label{display:block;font-size:13px;font-weight:600;color:#64748b;margin-bottom:5px}
  .fg input{width:100%%;padding:10px 14px;border:1px solid #e2e8f0;border-radius:8px;font-size:14px;outline:none;transition:border-color .15s}
  .fg input:focus{border-color:#0891b2;box-shadow:0 0 0 3px rgba(8,145,178,.1)}
  .btn{width:100%%;padding:12px;background:#0891b2;color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer}
  .btn:hover{background:#0e7490}
  .btn.secondary{display:block;text-align:center;text-decoration:none;margin-top:12px;background:#111827}
  .btn.secondary:hover{background:#1f2937}
  %s
  .error{background:#fef2f2;color:#ef4444;padding:10px 14px;border-radius:8px;margin-bottom:16px;font-size:13px}
</style>
</head>
<body>
<div class="card">
  <h1>Shorebird</h1>
  <p class="st">Self-Hosted · Sign in to continue</p>
  %s
  <form method="POST" action="">
    <div class="fg"><label for="email">Email</label><input type="email" id="email" name="email" placeholder="you@example.com" required autofocus></div>
    <div class="fg"><label for="password">Password</label><div class="password-field"><input type="password" id="password" name="password" autocomplete="current-password" placeholder="Enter password" required><button type="button" aria-controls="password" aria-label="Show password">Show</button></div></div>
    <button type="submit" class="btn">Sign In</button>
  </form>
  %s
</div>
%s
</body>
</html>`, passwordFieldStyle, errorHTML, ssoHTML, passwordToggleScript)
}
