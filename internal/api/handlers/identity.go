package handlers

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
)

func registerIdentityRoutes(r chi.Router, h *AuthHandler, authMw func(http.Handler) http.Handler) {
	r.Post("/revoke", h.revoke)
	account := r.With(authMw, requireLogin)
	account.Get("/api/sessions", h.sessions)
	account.Delete("/api/sessions/{id}", h.revokeSession)
	account.Get("/api/api-keys", h.personalKeys)
	account.Post("/api/api-keys", h.createPersonalKey)
	account.Delete("/api/api-keys/{id}", h.revokePersonalKey)
}

func requireLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		claims := middleware.GetClaims(r)
		if claims == nil || claims.PresentedAsKey {
			respondError(w, http.StatusForbidden, "A user login is required", nil)
			return
		}
		if r.Method != http.MethodGet && !claims.IsConsole() {
			respondError(w, http.StatusForbidden, "Sign in to the console to manage credentials", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type sessionInfo struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	IP         string    `json:"ip_address"`
	UserAgent  string    `json:"user_agent"`
	LastUsedAt time.Time `json:"last_used_at"`
	Current    bool      `json:"is_current"`
}

func (h *AuthHandler) sessions(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	sessions, err := h.DB.ListSessions(r.Context(), claims.UserID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not list sessions", nil)
		return
	}
	names := map[string]string{"console": "Shorebird Console", "cli": "Shorebird CLI", "legacy": "Legacy login"}
	rows := make([]sessionInfo, 0, len(sessions))
	for _, s := range sessions {
		rows = append(rows, sessionInfo{
			ID: s.ID, Name: names[s.Origin], IP: s.IPAddress, UserAgent: s.UserAgent,
			LastUsedAt: s.LastUsedAt.UTC(), Current: s.ID == claims.SessionID,
		})
	}
	respondJSON(w, http.StatusOK, map[string]any{"sessions": rows})
}

func (h *AuthHandler) revokeSession(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	sid := chi.URLParam(r, "id")
	if sid == "current" {
		sid = claims.SessionID
	}
	revokeResult(w, h.DB.RevokeSession(r.Context(), claims.UserID, sid))
}

func revokeResult(w http.ResponseWriter, err error) {
	switch {
	case db.NoRow(err):
		respondError(w, http.StatusNotFound, "Credential not found", nil)
	case err != nil:
		respondError(w, http.StatusInternalServerError, "Could not revoke credential", nil)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (h *AuthHandler) personalKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := h.DB.ListPersonalKeys(r.Context(), middleware.GetClaims(r).UserID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not list API keys", nil)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"api_keys": keys})
}

func (h *AuthHandler) revokePersonalKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		respondError(w, http.StatusBadRequest, "Invalid API key ID", nil)
		return
	}
	revokeResult(w, h.DB.RevokePersonalKey(r.Context(), middleware.GetClaims(r).UserID, id))
}

func (h *AuthHandler) createPersonalKey(w http.ResponseWriter, r *http.Request) {
	input, secret, ok := prepareKey(w, r)
	if !ok {
		return
	}
	key, err := h.DB.CreatePersonalKey(r.Context(), middleware.GetClaims(r).UserID, input)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not create API key", nil)
		return
	}
	respondJSON(w, http.StatusCreated, struct {
		db.APIKey
		Secret string `json:"api_key"`
	}{key, secret})
}

func prepareKey(w http.ResponseWriter, r *http.Request) (db.KeyInput, string, bool) {
	input, ok := keyInput(http.MaxBytesReader(w, r.Body, 16<<10))
	if !ok {
		respondError(w, http.StatusBadRequest, "Provide a name of 1 to 64 characters and an optional lifetime of 1 to 365 days or null", nil)
		return db.KeyInput{}, "", false
	}
	random, err := auth.GenerateRefreshToken()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not generate API key", nil)
		return db.KeyInput{}, "", false
	}
	secret := "sb_api_" + random
	input.TokenHash = hashToken(secret)
	return input, secret, true
}

func keyInput(body io.Reader) (db.KeyInput, bool) {
	var input db.KeyInput
	var name string
	days := 365
	// Match field names exactly and reject duplicate values, including null lifetimes.
	raw, err := io.ReadAll(body)
	if err != nil || !utf8.Valid(raw) {
		return input, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if open, err := dec.Token(); err != nil || open != json.Delim('{') {
		return input, false
	}
	seen := map[string]bool{}
	for dec.More() {
		key, err := dec.Token()
		field, ok := key.(string)
		if err != nil || !ok || seen[field] {
			return input, false
		}
		seen[field] = true
		switch field {
		case "name":
			if dec.Decode(&name) != nil || strings.IndexFunc(name, unicode.IsControl) >= 0 {
				return input, false
			}
		case "expires_in_days":
			var n *int
			if dec.Decode(&n) != nil {
				return input, false
			}
			if n == nil {
				days = 0
			} else if *n < 1 || *n > 365 {
				return input, false
			} else {
				days = *n
			}
		default:
			return input, false
		}
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') || dec.Decode(new(any)) != io.EOF {
		return input, false
	}
	input.Name = strings.TrimSpace(name)
	if input.Name == "" || utf8.RuneCountInString(input.Name) > 64 {
		return input, false
	}
	if days != 0 {
		expires := time.Now().UTC().AddDate(0, 0, days)
		input.ExpiresAt = &expires
	}
	return input, true
}
