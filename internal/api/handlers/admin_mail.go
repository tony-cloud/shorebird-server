package handlers

import (
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
)

func registerAdminAccountRoutes(r chi.Router, admin *AdminHandler, h *AuthHandler) {
	console := r.With(requireLogin, requireConsoleLogin, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if admin.requireAdmin(w, r) {
				r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
				next.ServeHTTP(w, r)
			}
		})
	})
	console.Get("/admin/smtp", h.getSMTP)
	console.Put("/admin/smtp", h.updateSMTP)
	console.Post("/admin/smtp/test", h.testSMTP)
	console.Post("/admin/invitations", h.inviteUser)
	console.Post("/admin/users/{userId}/admin", admin.SetUserAdmin)
	console.Post("/admin/users/{userId}/email", h.changeUserEmail)
	console.Post("/admin/users/{userId}/verify-email", admin.VerifyUserEmail)
	console.Post("/admin/users/{userId}/resend-verification", h.resendUserVerification)
}

func (h *AuthHandler) getSMTP(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, h.Mailer.Settings(r.Context()))
}

func (h *AuthHandler) updateSMTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		Password string `json:"password"`
		From     string `json:"from"`
		TLSMode  string `json:"tls_mode"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid SMTP settings.", nil)
		return
	}
	err := h.Mailer.Save(r.Context(), email.Config{
		Host: req.Host, Port: strconv.Itoa(req.Port), From: req.From, TLSMode: req.TLSMode,
		Username: req.Username, Password: req.Password,
	})
	switch {
	case errors.Is(err, email.ErrNotEditable):
		respondError(w, http.StatusServiceUnavailable, "Configure SMTP_MASTER_KEY before editing SMTP settings.", nil)
	case errors.Is(err, email.ErrPasswordRequired):
		respondError(w, http.StatusBadRequest, "Enter the password for this SMTP server and username.", nil)
	case errors.Is(err, email.ErrInvalidConfig):
		respondError(w, http.StatusBadRequest, "Check the SMTP host, port, sender, credentials and TLS mode.", nil)
	case err != nil:
		respondError(w, http.StatusInternalServerError, "Could not save SMTP settings.", nil)
	default:
		h.getSMTP(w, r)
	}
}

func (h *AuthHandler) testSMTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		To string `json:"to"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body.", nil)
		return
	}
	addr, ok := email.NormalizeAddress(req.To)
	if !ok {
		respondError(w, http.StatusBadRequest, "Enter a valid recipient email address.", nil)
		return
	}
	if err := h.Mailer.SendContext(r.Context(), addr, "Shorebird SMTP test", "This is a test message from your Shorebird server."); err != nil {
		mailDeliveryError(w)
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"to": addr})
}

func mailDeliveryError(w http.ResponseWriter) {
	respondError(w, http.StatusServiceUnavailable, "Could not send email. Check the SMTP settings and try again.", nil)
}

func unverifiedUser(w http.ResponseWriter, r *http.Request, store db.Store) *db.UserRow {
	userID, err := strconv.Atoi(chi.URLParam(r, "userId"))
	if err != nil || userID < 1 {
		respondError(w, http.StatusBadRequest, "Invalid user ID.", nil)
		return nil
	}
	user, err := store.GetUserByID(r.Context(), userID)
	if db.NoRow(err) {
		respondError(w, http.StatusNotFound, "User not found.", nil)
		return nil
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not load the user.", nil)
		return nil
	}
	if user.EmailVerified {
		respondError(w, http.StatusConflict, "Email is already verified.", nil)
		return nil
	}
	return user
}

func (h *AuthHandler) resendUserVerification(w http.ResponseWriter, r *http.Request) {
	user := unverifiedUser(w, r, h.DB)
	if user == nil {
		return
	}
	if !h.Mailer.Configured(r.Context()) || h.sendVerificationEmail(r, user.ID, user.Email) != nil {
		mailDeliveryError(w)
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"email": user.Email})
}

func (h *AdminHandler) VerifyUserEmail(w http.ResponseWriter, r *http.Request) {
	user := unverifiedUser(w, r, h.DB)
	if user == nil {
		return
	}
	var req struct {
		Email           string `json:"email"`
		ConfirmVerified bool   `json:"confirm_verified"`
	}
	if !decodeApproval(r, map[string]any{"email": &req.Email, "confirm_verified": &req.ConfirmVerified}) ||
		!req.ConfirmVerified || req.Email != user.Email {
		respondError(w, http.StatusBadRequest, "Confirm the identity and email address of this user.", nil)
		return
	}
	claims := middleware.GetClaims(r)
	if err := h.DB.MarkUserEmailVerifiedBy(r.Context(), claims.UserID, claims.SessionID, user.ID, req.Email); err != nil {
		adminEmailError(w, err)
		return
	}
	log.Printf("event=admin_verify_email actor_id=%d target_id=%d", claims.UserID, user.ID)
	w.WriteHeader(http.StatusNoContent)
}
