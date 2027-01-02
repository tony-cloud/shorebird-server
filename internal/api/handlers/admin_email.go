package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
)

// Each field must appear exactly once. A repeated confirmation must not
// override an earlier refusal in the same request.
func decodeApproval(r *http.Request, fields map[string]any) bool {
	dec := json.NewDecoder(r.Body)
	if open, err := dec.Token(); err != nil || open != json.Delim('{') {
		return false
	}
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok || fields[name] == nil || dec.Decode(fields[name]) != nil {
			return false
		}
		delete(fields, name)
	}
	end, err := dec.Token()
	return err == nil && end == json.Delim('}') && len(fields) == 0 && dec.Decode(new(any)) == io.EOF
}

func (h *AuthHandler) changeUserEmail(w http.ResponseWriter, r *http.Request) {
	var oldEmail, newEmail, password string
	var confirm bool
	id, err := strconv.Atoi(chi.URLParam(r, "userId"))
	if err != nil || id <= 0 || !decodeApproval(r, map[string]any{
		"email": &oldEmail, "new_email": &newEmail, "current_password": &password, "confirm_verified": &confirm,
	}) || !confirm || oldEmail == "" || password == "" {
		respondError(w, http.StatusBadRequest, "Confirm the user's identity and enter both addresses and your current password.", nil)
		return
	}
	address, ok := email.NormalizeAddress(newEmail)
	if !ok || strings.EqualFold(address, strings.TrimSpace(oldEmail)) {
		respondError(w, http.StatusBadRequest, "Enter a different, valid email address.", nil)
		return
	}
	claims := middleware.GetClaims(r)
	admin, err := h.DB.GetUserByID(r.Context(), claims.UserID)
	if err != nil || !admin.IsAdmin || !admin.EmailVerified {
		respondError(w, http.StatusForbidden, "Server administrator access required.", nil)
		return
	}
	if !h.verifyCurrentPassword(w, admin, password) {
		return
	}
	lock := h.loginLock(id)
	lock.Lock()
	defer lock.Unlock()
	state, err := h.DB.GetMFA(r.Context(), id)
	if err != nil {
		sessionFailure(w)
		return
	}
	err = h.DB.ChangeUserEmailBy(r.Context(), db.AdminEmailChange{
		ActorID: admin.ID, SessionID: claims.SessionID, ActorPasswordHash: admin.PasswordHash,
		UserID: id, OldEmail: oldEmail, NewEmail: address, MFAVersion: state.Version,
	})
	if err != nil {
		adminEmailError(w, err)
		return
	}
	h.challenges.invalidateUser(id)
	log.Printf("event=admin_change_email actor_id=%d target_id=%d", admin.ID, id)
	respondJSON(w, http.StatusOK, map[string]any{"email": address, "email_verified": true})
}

func adminEmailError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrNotAdmin):
		respondError(w, http.StatusForbidden, "Server administrator access required. Sign in again.", nil)
	case db.NoRow(err):
		respondError(w, http.StatusNotFound, "User not found.", nil)
	case errors.Is(err, db.ErrEmailInUse):
		respondError(w, http.StatusConflict, "That email address is already in use.", nil)
	case errors.Is(err, db.ErrAccountChanged):
		respondError(w, http.StatusConflict, "Account settings changed. Refresh the user list and try again.", nil)
	default:
		respondError(w, http.StatusInternalServerError, "Could not update the email address.", nil)
	}
}
