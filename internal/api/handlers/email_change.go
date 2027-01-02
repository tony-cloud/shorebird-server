package handlers

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
)

func (h *AuthHandler) beginEmailChange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email           string `json:"email"`
		CurrentPassword string `json:"current_password"`
	}
	if !decodeStrict(r, w, &req) {
		respondError(w, http.StatusBadRequest, "Enter your new email and current password.", nil)
		return
	}
	address, ok := email.NormalizeAddress(req.Email)
	if !ok {
		respondError(w, http.StatusBadRequest, "Enter a valid email address.", nil)
		return
	}
	claims := middleware.GetClaims(r)
	state, ok := h.loadFactors(w, r, claims.UserID)
	if !ok {
		return
	}
	user, err := h.DB.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		sessionFailure(w)
		return
	}
	if !h.verifyCurrentPassword(w, user, req.CurrentPassword) {
		return
	}
	if strings.EqualFold(address, strings.TrimSpace(user.Email)) {
		respondError(w, http.StatusBadRequest, "Enter a different email address.", nil)
		return
	}
	if _, err := h.DB.GetUserByEmail(r.Context(), address); err == nil {
		respondError(w, http.StatusConflict, "That email address is already in use.", nil)
		return
	} else if !db.NoRow(err) {
		sessionFailure(w)
		return
	}
	c := newChallenge(user, state.Version, changeEmail, claims.SessionID)
	c.newEmail = address
	h.startEmailChallenge(w, r, c)
}

func (h *AuthHandler) finishEmailChange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if !decodeStrict(r, w, &req) {
		respondError(w, http.StatusBadRequest, "Enter the code sent to your new email address.", nil)
		return
	}
	claims := middleware.GetClaims(r)
	c := h.challenges.acquire(req.Challenge, changeEmail, claims.SessionID, true)
	if c == nil {
		respondError(w, http.StatusBadRequest, "Invalid or expired request. Start again.", nil)
		return
	}
	consume := false
	defer func() { h.challenges.release(req.Challenge, c, consume) }()
	if !c.checkOTP(req.Challenge, req.Code) {
		respondError(w, http.StatusBadRequest, "Check your verification code and try again.", nil)
		return
	}
	consume = true
	if !h.applyEmailChange(w, r, claims.UserID, c) {
		return
	}
	log.Printf("event=email_change actor_id=%d", claims.UserID)
	// The address is already verified and committed. A failed notice cannot undo the change.
	if h.Mailer.SendContext(r.Context(), c.email, "Your Shorebird email changed",
		"Your Shorebird account now uses a different email address. If you did not make this change, contact your server administrator.") != nil {
		log.Printf("event=email_change_notice_failed actor_id=%d", claims.UserID)
	}
	respondJSON(w, http.StatusOK, map[string]string{"email": c.newEmail})
}

func (h *AuthHandler) applyEmailChange(w http.ResponseWriter, r *http.Request, userID int, c *pendingChallenge) bool {
	lock := h.loginLock(userID)
	lock.Lock()
	defer lock.Unlock()
	user, err := h.DB.GetUserByID(r.Context(), userID)
	if err != nil {
		sessionFailure(w)
		return false
	}
	state, ok := h.loadFactors(w, r, userID)
	if !ok {
		return false
	}
	if !c.matches(user, state) {
		err = db.ErrAccountChanged
	} else {
		err = h.DB.ChangeUserEmail(r.Context(), userID, c.email, user.PasswordHash, c.newEmail, c.version)
	}
	switch {
	case err == nil:
		return true
	case errors.Is(err, db.ErrEmailInUse):
		respondError(w, http.StatusConflict, "That email address is already in use.", nil)
	case errors.Is(err, db.ErrAccountChanged), db.NoRow(err):
		respondError(w, http.StatusConflict, "Account settings changed. Start again.", nil)
	default:
		respondError(w, http.StatusInternalServerError, "Could not update the email address.", nil)
	}
	return false
}
