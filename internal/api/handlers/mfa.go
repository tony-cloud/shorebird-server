package handlers

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/db"
)

func registerMFARoutes(r chi.Router, h *AuthHandler, authMw func(http.Handler) http.Handler) {
	for _, op := range []string{"status", "email/send", "passkey/begin", "verify"} {
		r.Post("/mfa/"+op, func(w http.ResponseWriter, r *http.Request) { h.loginFactor(w, r, op) })
	}
	account := r.With(authMw, requireLogin, requireConsoleLogin)
	account.Get("/api/mfa", h.factorSettings)
	for _, op := range []string{"email/begin", "passkeys/begin", "email/disable", "passkeys/remove", "recovery/regenerate"} {
		account.Post("/api/mfa/"+op, func(w http.ResponseWriter, r *http.Request) { h.manageFactor(w, r, op) })
	}
	account.Post("/api/mfa/email/finish", func(w http.ResponseWriter, r *http.Request) { h.finishEnrollment(w, r, enrollEmail) })
	account.Post("/api/mfa/passkeys/finish", func(w http.ResponseWriter, r *http.Request) { h.finishEnrollment(w, r, enrollPasskey) })
}

func requireConsoleLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if claims := middleware.GetClaims(r); claims == nil || !claims.IsConsole() {
			respondError(w, http.StatusForbidden, "Sign in to the console to manage credentials.", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type factors struct {
	db.MFAState
	keys     []passkey
	recovery []string
}

func (state *factors) enabled() bool { return state.EmailEnabled || len(state.keys) > 0 }

func (h *AuthHandler) loadFactors(w http.ResponseWriter, r *http.Request, uid int) (*factors, bool) {
	row, err := h.DB.GetMFA(r.Context(), uid)
	state := &factors{MFAState: row}
	if err != nil || json.Unmarshal([]byte(row.PasskeysJSON), &state.keys) != nil || state.keys == nil ||
		json.Unmarshal([]byte(row.RecoveryHashesJSON), &state.recovery) != nil || state.recovery == nil {
		respondError(w, http.StatusInternalServerError, "Could not read two-factor settings.", nil)
		return nil, false
	}
	return state, true
}

func (h *AuthHandler) saveFactors(w http.ResponseWriter, r *http.Request, uid int, state *factors) bool {
	if !state.enabled() {
		state.recovery = []string{}
	}
	keys, err := json.Marshal(state.keys)
	if err != nil {
		sessionFailure(w)
		return false
	}
	hashes, _ := json.Marshal(state.recovery)
	state.PasskeysJSON, state.RecoveryHashesJSON = string(keys), string(hashes)
	err = h.DB.SaveMFA(r.Context(), uid, state.MFAState)
	if errors.Is(err, db.ErrMFAConflict) {
		respondError(w, http.StatusConflict, "Two-factor settings changed. Start again.", nil)
		return false
	}
	if err != nil {
		sessionFailure(w)
		return false
	}
	state.Version++
	return true
}

func (state *factors) newRecoveryCodes() []string {
	codes := make([]string, 10)
	state.recovery = make([]string, len(codes))
	for i := range codes {
		codes[i] = generateCode()[:32]
		state.recovery[i] = hashToken(codes[i])
	}
	return codes
}

func (state *factors) useRecoveryCode(code string) bool {
	hash := hashToken(code)
	for i, digest := range state.recovery {
		if subtle.ConstantTimeCompare([]byte(hash), []byte(digest)) == 1 {
			state.recovery = slices.Delete(state.recovery, i, i+1)
			return true
		}
	}
	return false
}

func (h *AuthHandler) methods(r *http.Request, state *factors) []string {
	methods := []string{}
	if len(state.keys) > 0 && h.relyingParty() != nil {
		methods = append(methods, "passkey")
	}
	if state.EmailEnabled && h.Mailer.Configured(r.Context()) {
		methods = append(methods, "email")
	}
	if len(state.recovery) > 0 {
		methods = append(methods, "recovery")
	}
	return methods
}

type mfaRequest struct {
	Email           *string         `json:"email,omitempty"`
	Challenge       string          `json:"challenge"`
	Method          string          `json:"method"`
	Code            string          `json:"code"`
	Credential      json.RawMessage `json:"credential"`
	CurrentPassword string          `json:"current_password"`
	Name            string          `json:"name"`
	ID              string          `json:"id"`
}

func readMFA(w http.ResponseWriter, r *http.Request) *mfaRequest {
	var req mfaRequest
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	if decodeJSON(r, &req) != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return nil
	}
	return &req
}

func (h *AuthHandler) loginFactor(w http.ResponseWriter, r *http.Request, op string) {
	req := readMFA(w, r)
	if req == nil {
		return
	}
	c := h.challenges.acquire(req.Challenge, signIn, "", op == "verify")
	if c == nil {
		respondError(w, http.StatusUnauthorized, "Invalid or expired request. Sign in again.", nil)
		return
	}
	consume := false
	defer func() { h.challenges.release(req.Challenge, c, consume) }()
	lock := h.loginLock(c.userID)
	lock.RLock()
	defer lock.RUnlock()
	user, err := h.DB.GetUserByID(r.Context(), c.userID)
	if err != nil {
		sessionFailure(w)
		return
	}
	state, ok := h.loadFactors(w, r, user.ID)
	if !ok {
		return
	}
	if !c.matches(user, state) || !state.enabled() {
		consume = true
		respondError(w, http.StatusUnauthorized, "Account settings changed. Sign in again.", nil)
		return
	}
	keys := passkeyUser{user, state.keys}
	switch op {
	case "status":
		respondJSON(w, http.StatusOK, map[string]any{"methods": h.methods(r, state)})
	case "email/send":
		if !state.EmailEnabled {
			respondError(w, http.StatusForbidden, "Email verification is not enabled.", nil)
			return
		}
		if h.sendOTP(w, r, req.Challenge, c) {
			respondJSON(w, http.StatusOK, map[string]bool{"sent": true})
		}
	case "passkey/begin":
		rp := h.relyingParty()
		if rp == nil || len(state.keys) == 0 {
			respondError(w, http.StatusForbidden, "Passkeys are unavailable.", nil)
			return
		}
		opts, session, err := rp.BeginLogin(keys, webauthn.WithUserVerification(protocol.VerificationRequired))
		if err != nil {
			sessionFailure(w)
			return
		}
		c.webauthn = session
		respondJSON(w, http.StatusOK, opts)
	case "verify":
		valid := false
		switch req.Method {
		case "email":
			valid = state.EmailEnabled && c.checkOTP(req.Challenge, req.Code)
		case "passkey":
			valid = keys.verify(h.relyingParty(), c.webauthn, req.Credential)
		case "recovery":
			valid = state.useRecoveryCode(req.Code)
		}
		if !valid {
			respondError(w, http.StatusUnauthorized, "Verification failed. Check your code or try another method.", nil)
			return
		}
		consume = true
		if req.Method != "email" && !h.saveFactors(w, r, user.ID, state) {
			return
		}
		c.target.browser = false
		h.completeSignIn(w, r, user, c.target, state.Version)
	}
}

func (h *AuthHandler) factorSettings(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	state, ok := h.loadFactors(w, r, claims.UserID)
	if !ok {
		return
	}
	keys := make([]map[string]string, 0, len(state.keys))
	for _, p := range state.keys {
		keys = append(keys, map[string]string{"id": p.id(), "name": p.Name})
	}
	respondJSON(w, http.StatusOK, map[string]any{"email": claims.Email, "email_enabled": state.EmailEnabled, "passkeys": keys,
		"recovery_codes_remaining": len(state.recovery), "passkey_available": h.relyingParty() != nil, "email_available": h.Mailer.Configured(r.Context())})
}

func (h *AuthHandler) manageFactor(w http.ResponseWriter, r *http.Request, op string) {
	req := readMFA(w, r)
	if req == nil {
		return
	}
	claims := middleware.GetClaims(r)
	lock := h.loginLock(claims.UserID)
	lock.Lock()
	defer lock.Unlock()
	// Password resets also advance the MFA version. Read it first so a reset
	// during the password check makes the subsequent factor write conflict.
	state, ok := h.loadFactors(w, r, claims.UserID)
	if !ok {
		return
	}
	user, err := h.DB.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		sessionFailure(w)
		return
	}
	if !h.verifyCurrentPasswordLocked(w, user, req.CurrentPassword) {
		return
	}
	result := map[string]any{}
	switch op {
	case "email/begin":
		if req.Email != nil && *req.Email != user.Email {
			respondError(w, http.StatusConflict, "Your email changed. Review your account and start again.", nil)
			return
		}
		if state.EmailEnabled {
			respondError(w, http.StatusConflict, "Email verification is already enabled.", nil)
			return
		}
		c := newChallenge(user, state.Version, enrollEmail, claims.SessionID)
		h.startEmailChallenge(w, r, c)
		return
	case "passkeys/begin":
		rp := h.relyingParty()
		if rp == nil || len(state.keys) >= 16 {
			respondError(w, http.StatusConflict, "Cannot add another passkey.", nil)
			return
		}
		keys := passkeyUser{user, state.keys}
		opts, session, err := rp.BeginRegistration(keys, webauthn.WithExclusions(webauthn.Credentials(keys.WebAuthnCredentials()).CredentialDescriptors()))
		if err != nil {
			sessionFailure(w)
			return
		}
		c := newChallenge(user, state.Version, enrollPasskey, claims.SessionID)
		c.webauthn = session
		if id := h.challenges.add(w, c); id != "" {
			respondJSON(w, http.StatusOK, map[string]any{"challenge": id, "publicKey": opts.Response})
		}
		return
	case "email/disable":
		state.EmailEnabled = false
	case "passkeys/remove":
		i := slices.IndexFunc(state.keys, func(p passkey) bool { return p.id() == req.ID })
		if i < 0 {
			respondError(w, http.StatusNotFound, "Passkey not found.", nil)
			return
		}
		state.keys = slices.Delete(state.keys, i, i+1)
	case "recovery/regenerate":
		if !state.enabled() {
			respondError(w, http.StatusConflict, "Enable a second factor first.", nil)
			return
		}
		result["recovery_codes"] = state.newRecoveryCodes()
	}
	if h.saveFactors(w, r, user.ID, state) {
		respondJSON(w, http.StatusOK, result)
	}
}

func (h *AuthHandler) finishEnrollment(w http.ResponseWriter, r *http.Request, intent string) {
	req := readMFA(w, r)
	if req == nil {
		return
	}
	claims := middleware.GetClaims(r)
	c := h.challenges.acquire(req.Challenge, intent, claims.SessionID, true)
	if c == nil {
		respondError(w, http.StatusBadRequest, "Invalid or expired request. Start again.", nil)
		return
	}
	consume := false
	defer func() { h.challenges.release(req.Challenge, c, consume) }()
	lock := h.loginLock(claims.UserID)
	lock.Lock()
	defer lock.Unlock()
	user, err := h.DB.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		sessionFailure(w)
		return
	}
	state, ok := h.loadFactors(w, r, user.ID)
	if !ok {
		return
	}
	if !c.matches(user, state) {
		consume = true
		respondError(w, http.StatusConflict, "Account settings changed. Start again.", nil)
		return
	}
	first := !state.enabled()
	if intent == enrollEmail {
		if !c.checkOTP(req.Challenge, req.Code) {
			respondError(w, http.StatusBadRequest, "Check your verification code and try again.", nil)
			return
		}
		state.EmailEnabled = true
	} else {
		name := strings.TrimSpace(req.Name)
		if name == "" || utf8.RuneCountInString(name) > 64 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			respondError(w, http.StatusBadRequest, "Enter a passkey name with 1 to 64 characters.", nil)
			return
		}
		credential := (passkeyUser{user, state.keys}).register(h.relyingParty(), c.webauthn, req.Credential)
		if credential == nil {
			respondError(w, http.StatusBadRequest, "Could not verify this passkey.", nil)
			return
		}
		state.keys = append(state.keys, passkey{Name: name, Credential: *credential})
	}
	consume = true
	result := map[string]any{}
	if first {
		result["recovery_codes"] = state.newRecoveryCodes()
	}
	if h.saveFactors(w, r, user.ID, state) {
		respondJSON(w, http.StatusOK, result)
	}
}
