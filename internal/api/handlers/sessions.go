package handlers

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
)

const refreshLifetime = 30 * 24 * time.Hour

func newLoginSession(r *http.Request, userID int, origin string, expires time.Time) db.LoginSession {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := ""
	if addr := net.ParseIP(host); addr != nil {
		ip = addr.String()
	}
	ua := r.UserAgent()
	ua = strings.ToValidUTF8(ua[:min(len(ua), 512)], "")
	return db.LoginSession{
		ID: uuid.NewString(), UserID: userID, Origin: origin, IPAddress: clientIPForRecords(r, ip), UserAgent: ua,
		LastUsedAt: time.Now().UTC(), ExpiresAt: expires,
	}
}

func sessionFailure(w http.ResponseWriter) {
	respondError(w, http.StatusInternalServerError, "Could not update the login session", nil)
}

func rejectRefresh(w http.ResponseWriter, oauth bool) {
	if oauth {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "message": "Invalid refresh token"})
		return
	}
	respondError(w, http.StatusUnauthorized, "Invalid refresh token", nil)
}

// Issue only after validation and signing succeed. The conditional database
// write is the final check against concurrent revocation or rotation.
func (h *AuthHandler) issueCredentials(w http.ResponseWriter, r *http.Request, user *db.UserRow, session *db.LoginSession, origin, oldHash string, oauth bool) {
	expires := time.Now().UTC().Add(refreshLifetime)
	create := session == nil
	if create {
		fresh := newLoginSession(r, user.ID, origin, expires)
		session = &fresh
	}
	token, err := h.AuthService.GenerateSessionToken(user.ID, user.Email, session.ID)
	if err != nil {
		sessionFailure(w)
		return
	}
	random, err := auth.GenerateRefreshToken()
	if err != nil {
		sessionFailure(w)
		return
	}
	refresh := "sb_rt_" + random
	newHash := hashToken(refresh)
	switch {
	case create && oldHash != "":
		err = h.DB.ExchangeLegacyRefresh(r.Context(), *session, oldHash, newHash)
	case create:
		err = h.DB.CreateSession(r.Context(), *session, newHash)
	case oldHash != "":
		_, err = h.DB.RotateSession(r.Context(), oldHash, newHash, expires)
	default:
		_, err = h.DB.RenewSession(r.Context(), user.ID, session.ID, newHash, expires)
	}
	if db.NoRow(err) {
		rejectRefresh(w, oauth)
		return
	}
	if err != nil {
		sessionFailure(w)
		return
	}
	if oauth {
		respondJSON(w, http.StatusOK, oauthTokenResponse{
			AccessToken: token, RefreshToken: refresh, TokenType: "Bearer", ExpiresIn: int(h.AuthService.TokenDuration().Seconds()),
		})
		return
	}
	respondJSON(w, http.StatusOK, models.AuthTokenResponse{
		Token: token, RefreshToken: refresh, Email: user.Email, MustChangePassword: user.MustChangePassword,
	})
}

func (h *AuthHandler) refreshUser(w http.ResponseWriter, r *http.Request, id int, oauth bool) *db.UserRow {
	user, err := h.DB.GetUserByID(r.Context(), id)
	if err != nil && !db.NoRow(err) {
		sessionFailure(w)
		return nil
	}
	if err != nil || !user.EmailVerified {
		respondError(w, http.StatusForbidden, "Email verification required", nil)
		return nil
	}
	if !oauth && user.MustChangePassword {
		respondError(w, http.StatusForbidden, "Password change required", nil)
		return nil
	}
	return user
}

func (h *AuthHandler) rotateRefresh(w http.ResponseWriter, r *http.Request, old string, oauth bool) {
	if old == "" || strings.HasPrefix(old, "sb_api_") || strings.HasPrefix(old, auth.GitHubActionsTokenPrefix) {
		rejectRefresh(w, oauth)
		return
	}
	oldHash := hashToken(old)
	session, err := h.DB.FindRefreshSession(r.Context(), oldHash)
	if db.NoRow(err) {
		// Pre-upgrade refresh tokens had no trusted login origin.
		legacy, consumeErr := h.DB.ConsumeAccountToken(r.Context(), oldHash, "refresh")
		if db.NoRow(consumeErr) {
			rejectRefresh(w, oauth)
			return
		}
		if consumeErr != nil {
			sessionFailure(w)
			return
		}
		user := h.refreshUser(w, r, legacy.UserID, oauth)
		if user != nil {
			h.issueCredentials(w, r, user, nil, "legacy", oldHash, oauth)
		}
		return
	}
	if err != nil {
		sessionFailure(w)
		return
	}
	if user := h.refreshUser(w, r, session.UserID, oauth); user != nil {
		h.issueCredentials(w, r, user, session, "", oldHash, oauth)
	}
}

// Refresh accepts a JSON refresh secret or an existing signed bearer.
func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var req struct {
			RefreshToken string `json:"refresh_token"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := decodeJSON(r, &req); err != nil {
			respondError(w, http.StatusBadRequest, "Invalid request body", nil)
			return
		}
		if req.RefreshToken != "" {
			h.rotateRefresh(w, r, req.RefreshToken, false)
			return
		}
	}
	claims, _, err := h.AuthService.ParseBearer(r.Header.Get("Authorization"))
	if err != nil || claims == nil {
		rejectRefresh(w, false)
		return
	}
	var session *db.LoginSession
	if claims.SessionID != "" {
		session, err = h.DB.UseSession(r.Context(), claims.UserID, claims.SessionID)
		if err != nil && !db.NoRow(err) {
			sessionFailure(w)
			return
		}
		if err != nil || claims.PresentedAsKey && session.Origin == "console" {
			rejectRefresh(w, false)
			return
		}
	}
	if user := h.refreshUser(w, r, claims.UserID, false); user != nil {
		h.issueCredentials(w, r, user, session, "legacy", "", false)
	}
}

func (h *AuthHandler) revoke(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || strings.TrimSpace(r.PostForm.Get("token")) == "" {
		respondError(w, http.StatusBadRequest, "A refresh token is required", nil)
		return
	}
	if err := h.DB.RevokeRefresh(r.Context(), hashToken(r.PostForm.Get("token"))); err != nil {
		sessionFailure(w)
		return
	}
	w.WriteHeader(http.StatusOK)
}
