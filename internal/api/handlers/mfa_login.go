package handlers

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
)

type loginTarget struct {
	browser                   bool
	callback                  string
	issuer, clientID, subject string
}

func validCLICallback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "/callback" {
		return false
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
	default:
		return false
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port > 0 && raw == "http://"+u.Host+"/callback"
}

// Serialize account resets with the final session or authorization-code issuance.
func (h *AuthHandler) loginLock(userID int) *sync.RWMutex {
	return &h.loginLocks[uint(userID)%uint(len(h.loginLocks))]
}

func (h *AuthHandler) beginSignIn(w http.ResponseWriter, r *http.Request, user *db.UserRow, target loginTarget) {
	lock := h.loginLock(user.ID)
	lock.RLock()
	defer lock.RUnlock()
	state, ok := h.loadFactors(w, r, user.ID)
	if !ok {
		return
	}
	current, err := h.DB.GetUserByID(r.Context(), user.ID)
	if err != nil {
		sessionFailure(w)
		return
	}
	if current.Email != user.Email || current.PasswordHash != user.PasswordHash {
		respondError(w, http.StatusUnauthorized, "Account settings changed. Sign in again.", nil)
		return
	}
	user = current
	if !user.EmailVerified {
		respondError(w, http.StatusForbidden, "Email verification required", strPtr("Verify your email address before signing in."))
		return
	}
	if !state.enabled() {
		h.completeSignIn(w, r, user, target, state.Version)
		return
	}
	c := newChallenge(user, state.Version, signIn, "")
	c.target = target
	id := h.challenges.add(w, c)
	if id == "" {
		return
	}
	if target.browser {
		http.Redirect(w, r, "/#mfa="+id, http.StatusFound)
		return
	}
	respondJSON(w, http.StatusAccepted, map[string]any{"mfa_required": true, "challenge": id, "methods": h.methods(r, state)})
}

func (h *AuthHandler) completeSignIn(w http.ResponseWriter, r *http.Request, user *db.UserRow, target loginTarget, version int64) {
	if target.subject != "" {
		if err := h.DB.LinkSSOUserByEmail(r.Context(), target.issuer, target.subject, user.ID, user.Email); err != nil {
			respondError(w, http.StatusForbidden, "Could not link this SSO account.", nil)
			return
		}
	}
	if target.callback != "" {
		redirect := target.callback + "?code=" + globalCodeStore.issue(user, version)
		if target.browser {
			http.Redirect(w, r, redirect, http.StatusFound)
		} else {
			respondJSON(w, http.StatusOK, map[string]string{"redirect_url": redirect})
		}
		return
	}
	if target.issuer == "" {
		h.issueCredentials(w, r, user, nil, "console", "", false)
		return
	}
	session := newLoginSession(r, user.ID, "console", time.Now().UTC().Add(h.AuthService.TokenDuration()))
	token, err := h.AuthService.GenerateSessionToken(user.ID, user.Email, session.ID)
	if err != nil || h.DB.CreateSession(r.Context(), session, "") != nil {
		sessionFailure(w)
		return
	}
	if !target.browser {
		respondJSON(w, http.StatusOK, map[string]any{"token": token, "email": user.Email, "must_change_password": user.MustChangePassword})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<html><body><script>localStorage.setItem('shorebird_token', %q); location.href='/';</script></body></html>`, token)
}

const ssoCookie = "shorebird_sso"

func (h *AuthHandler) SSOLogin(w http.ResponseWriter, r *http.Request) {
	settings, err := h.DB.ListSettings(r.Context())
	endpoint := strings.TrimRight(settings["casdoor_endpoint"], "/")
	clientID := settings["casdoor_client_id"]
	if err != nil || endpoint == "" || clientID == "" {
		respondError(w, http.StatusBadRequest, "SSO is not configured", nil)
		return
	}
	callback := r.URL.Query().Get("continue")
	if callback != "" && !validCLICallback(callback) {
		respondError(w, http.StatusBadRequest, "Invalid CLI callback", nil)
		return
	}
	binding := generateURLToken()
	state := h.ssoStates.add(w, &pendingChallenge{intent: ssoState, sessionID: hashToken(binding),
		target: loginTarget{browser: true, callback: callback, issuer: endpoint, clientID: clientID}})
	if state == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: binding, Path: "/auth/sso/callback", MaxAge: int(challengeLifetime.Seconds()),
		Secure: r.TLS != nil || strings.HasPrefix(h.BaseURL, "https://"), HttpOnly: true, SameSite: http.SameSiteLaxMode})
	values := url.Values{"client_id": {clientID}, "response_type": {"code"}, "scope": {"openid profile email"},
		"redirect_uri": {h.publicBaseURL(r) + "/auth/sso/callback"}, "state": {state}}
	if settings["casdoor_organization"] != "" {
		values.Set("organization", settings["casdoor_organization"])
	}
	http.Redirect(w, r, endpoint+"/login/oauth/authorize?"+values.Encode(), http.StatusFound)
}

func (h *AuthHandler) SSOCallback(w http.ResponseWriter, r *http.Request) {
	code, state := r.URL.Query().Get("code"), r.URL.Query().Get("state")
	cookie, err := r.Cookie(ssoCookie)
	if err != nil || code == "" || state == "" {
		respondError(w, http.StatusBadRequest, "Restart SSO sign-in.", nil)
		return
	}
	c := h.ssoStates.acquire(state, ssoState, hashToken(cookie.Value), true)
	if c == nil {
		respondError(w, http.StatusBadRequest, "Restart SSO sign-in.", nil)
		return
	}
	target := c.target
	h.ssoStates.release(state, c, true)
	settings, err := h.DB.ListSettings(r.Context())
	if err != nil || target.issuer != strings.TrimRight(settings["casdoor_endpoint"], "/") || target.clientID != settings["casdoor_client_id"] {
		respondError(w, http.StatusBadRequest, "SSO settings changed. Restart sign-in.", nil)
		return
	}
	profile, err := h.exchangeCasdoorProfile(r, code, settings)
	if err != nil {
		respondError(w, http.StatusBadGateway, "SSO login failed", nil)
		return
	}
	id, err := h.DB.GetSSOUserID(r.Context(), target.issuer, profile.Subject)
	if err == nil {
		user, err := h.DB.GetUserByID(r.Context(), id)
		if err != nil {
			sessionFailure(w)
			return
		}
		h.beginSignIn(w, r, user, target)
		return
	}
	if !db.NoRow(err) {
		sessionFailure(w)
		return
	}
	if profile.Email == "" || !profile.EmailVerified {
		respondError(w, http.StatusForbidden, "Verify your email with the SSO provider before linking your account.", nil)
		return
	}
	user, err := h.DB.GetUserByEmail(r.Context(), profile.Email)
	if db.NoRow(err) {
		h.createSSOUser(w, r, profile)
		return
	}
	if err != nil {
		sessionFailure(w)
		return
	}
	// An identity becomes linked only after local verification and any enrolled second factor.
	target.subject = profile.Subject
	h.beginSignIn(w, r, user, target)
}

func (h *AuthHandler) createSSOUser(w http.ResponseWriter, r *http.Request, profile *casdoorProfile) {
	if !h.boolSetting(r, "sso_registration_enabled", false) {
		respondError(w, http.StatusForbidden, "SSO registration is disabled", nil)
		return
	}
	if !h.Mailer.Configured(r.Context()) {
		respondError(w, http.StatusServiceUnavailable, "Email verification is unavailable. Contact the administrator.", nil)
		return
	}
	passwordHash, err := auth.HashPassword(generateURLToken())
	if err != nil {
		sessionFailure(w)
		return
	}
	id, err := h.DB.CreateUser(r.Context(), profile.Email, profile.Name, passwordHash)
	if err != nil {
		respondError(w, http.StatusConflict, "Could not create the SSO account. Restart sign-in.", nil)
		return
	}
	orgID, err := h.DB.CreateOrganization(r.Context(), profile.Name+"'s Org", "team")
	if err != nil || h.DB.AddUserToOrganization(r.Context(), id, orgID, "admin") != nil {
		respondError(w, http.StatusInternalServerError, "Could not create the organization.", nil)
		return
	}
	user, err := h.DB.GetUserByID(r.Context(), id)
	if err != nil || h.sendVerificationEmail(r, id, user.Email) != nil {
		respondError(w, http.StatusBadGateway, "Could not send verification email. Request another link before signing in.", nil)
		return
	}
	respondError(w, http.StatusForbidden, "Check your email to verify your account, then sign in again.", nil)
}
