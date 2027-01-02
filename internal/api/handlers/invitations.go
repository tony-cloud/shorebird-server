package handlers

import (
	"context"
	"encoding/base64"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
)

// Invitation links are sent out of band. The request Host must never choose
// the destination that receives an invitation token.
func invitationBaseURL(base string) (string, bool) {
	u, err := url.Parse(base)
	if err != nil || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(base, "#") {
		return "", false
	}
	local := strings.EqualFold(u.Hostname(), "localhost") || net.ParseIP(u.Hostname()).IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", false
	}
	return strings.TrimRight(u.String(), "/"), true
}

func (h *AuthHandler) inviteUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email           string `json:"email"`
		Delivery        string `json:"delivery"`
		ConfirmVerified bool   `json:"confirm_verified"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body.", nil)
		return
	}
	addr, ok := email.NormalizeAddress(req.Email)
	if !ok {
		respondError(w, http.StatusBadRequest, "Enter a valid email address.", nil)
		return
	}
	manual := req.Delivery == "manual"
	if manual && !req.ConfirmVerified || !manual && req.Delivery != "" && req.Delivery != "email" {
		respondError(w, http.StatusBadRequest, "Choose email delivery or confirm the recipient’s identity for a manual invitation.", nil)
		return
	}
	base, ok := invitationBaseURL(h.BaseURL)
	if !ok {
		respondError(w, http.StatusServiceUnavailable, "Set SERVER_BASE_URL to the public HTTPS address before inviting users.", nil)
		return
	}
	if !manual && !h.Mailer.Configured(r.Context()) {
		mailDeliveryError(w)
		return
	}
	token := generateURLToken()
	digest := hashToken(token)
	actor := middleware.GetClaims(r).UserID
	lifetime := 24 * time.Hour
	if manual {
		lifetime = time.Hour
	}
	expires := time.Now().UTC().Add(lifetime)
	err := h.DB.CreateInvitation(r.Context(), addr, digest, actor, expires)
	if db.NoRow(err) {
		respondError(w, http.StatusConflict, "An account already exists for this email address.", nil)
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not create the invitation.", nil)
		return
	}
	link := base + "/dashboard#invite=" + token
	if manual {
		log.Printf("event=admin_manual_invitation actor_id=%d target_email_hash=%s", actor, hashToken(addr))
		respondJSON(w, http.StatusCreated, map[string]any{"invite_url": link, "expires_at": expires})
		return
	}
	body := "Use this link to create your Shorebird account. It expires in 24 hours.\n\n" + link
	if err := h.Mailer.SendContext(r.Context(), addr, "Shorebird account invitation", body); err != nil {
		// Revoke only this attempt, even if the caller disconnected during delivery.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		if err := h.DB.RevokeInvitation(ctx, digest); err != nil {
			respondError(w, http.StatusInternalServerError, "Could not confirm delivery or revoke the invitation. Send a new invitation to replace it.", nil)
			return
		}
		mailDeliveryError(w)
		return
	}
	respondJSON(w, http.StatusCreated, map[string]string{"email": addr})
}

func (h *AuthHandler) AcceptInvitation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		Token    string `json:"token"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body.", nil)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !validAccountName(req.Name) || len(req.Password) < 6 || len(req.Password) > 72 {
		respondError(w, http.StatusBadRequest, "Enter a name of 1 to 128 characters and a password of 6 to 72 bytes.", nil)
		return
	}
	const invalid = "This invitation is invalid or has expired. Request a new invitation."
	if raw, err := base64.RawURLEncoding.DecodeString(req.Token); err != nil || len(raw) != 32 {
		respondError(w, http.StatusBadRequest, invalid, nil)
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not secure the password.", nil)
		return
	}
	addr, err := h.DB.AcceptInvitation(r.Context(), hashToken(req.Token), req.Name, hash)
	if db.NoRow(err) {
		respondError(w, http.StatusBadRequest, invalid, nil)
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not create the account.", nil)
		return
	}
	respondJSON(w, http.StatusCreated, map[string]string{"email": addr})
}

func validAccountName(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= 128 && strings.IndexFunc(name, unicode.IsControl) < 0
}
