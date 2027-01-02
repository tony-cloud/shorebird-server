package handlers

import (
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
)

func (h *AuthHandler) verifyCurrentPassword(w http.ResponseWriter, user *db.UserRow, password string) bool {
	lock := h.loginLock(user.ID)
	lock.Lock()
	defer lock.Unlock()
	return h.verifyCurrentPasswordLocked(w, user, password)
}

// Hold loginLock across the password check and any dependent change.
func (h *AuthHandler) verifyCurrentPasswordLocked(w http.ResponseWriter, user *db.UserRow, password string) bool {
	if !user.EmailVerified || password == "" {
		respondError(w, http.StatusForbidden, "Enter your current password.", nil)
		return false
	}
	if !h.reauth.allow(user.ID) {
		respondError(w, http.StatusTooManyRequests, "Too many failed verifications. Try again later.", nil)
		return false
	}
	if auth.CheckPassword(user.PasswordHash, password) != nil {
		h.reauth.fail(user.ID)
		respondError(w, http.StatusForbidden, "Current password is incorrect.", nil)
		return false
	}
	h.reauth.succeed(user.ID)
	return true
}

func (h *AuthHandler) resetMFA(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	admin, err := h.DB.GetUserByID(r.Context(), claims.UserID)
	if err != nil || !admin.IsAdmin || !admin.EmailVerified {
		respondError(w, http.StatusForbidden, "Server administrator access required.", nil)
		return
	}
	var req struct {
		Email           string `json:"email"`
		CurrentPassword string `json:"current_password"`
		Confirm         bool   `json:"confirm_reset"`
	}
	id, err := strconv.Atoi(chi.URLParam(r, "userId"))
	if err != nil || id <= 0 || !decodeStrict(r, w, &req) || !req.Confirm || req.Email == "" {
		respondError(w, http.StatusBadRequest, "Confirm the reset and enter the account email.", nil)
		return
	}
	if !h.verifyCurrentPassword(w, admin, req.CurrentPassword) {
		return
	}
	lock := h.loginLock(id)
	lock.Lock()
	defer lock.Unlock()
	target, err := h.DB.GetUserByID(r.Context(), id)
	if db.NoRow(err) {
		respondError(w, http.StatusNotFound, "User not found.", nil)
		return
	}
	if err != nil {
		sessionFailure(w)
		return
	}
	if target.Email != req.Email {
		respondError(w, http.StatusBadRequest, "The email does not match this account.", nil)
		return
	}
	state, err := h.DB.GetMFA(r.Context(), id)
	if err != nil {
		sessionFailure(w)
		return
	}
	err = h.DB.ResetMFA(r.Context(), id, state.Version)
	if errors.Is(err, db.ErrMFAConflict) {
		respondError(w, http.StatusConflict, "Two-factor settings changed. Review the account and try again.", nil)
		return
	}
	if err != nil {
		sessionFailure(w)
		return
	}
	h.challenges.invalidateUser(id)
	log.Printf("admin.mfa.reset actor_id=%d target_id=%d", admin.ID, id)
	respondJSON(w, http.StatusOK, map[string]bool{"reset": true})
}

func (s *challengeStore) invalidateUser(userID int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, c := range s.pending {
		if c.userID == userID {
			delete(s.pending, id)
		}
	}
	delete(s.lastSent, mailBucket{userID: userID})
	delete(s.lastSent, mailBucket{userID: userID, changing: true})
}
