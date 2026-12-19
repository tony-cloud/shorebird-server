package middleware

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
)

type actionsTestStore struct {
	db.Store
	calls          int
	hash, audience string
	err            error
}

func (s *actionsTestStore) UseGitHubActionsToken(_ context.Context, hash, audience string) (*db.ServicePrincipal, error) {
	s.calls++
	s.hash, s.audience = hash, audience
	if s.err != nil {
		return nil, s.err
	}
	return &db.ServicePrincipal{ID: 1 << 32, Organization: db.OrgMembershipRow{OrgID: 12, Role: "viewer"}}, nil
}

func TestGitHubActionsBearer(t *testing.T) {
	service := auth.NewService("test", time.Hour)
	const audience = "https://server.test/auth"
	token := auth.GitHubActionsTokenPrefix + strings.Repeat("ad", 32)
	for _, tc := range []struct {
		name, header  string
		disabled      bool
		err           error
		status, calls int
	}{
		{"Valid", "Bearer " + token, false, nil, 204, 1},
		{"Disabled", "Bearer " + token, true, nil, 401, 0},
		{"WrongScheme", "Basic " + token, false, nil, 401, 0},
		{"Wrapped", "Bearer sb_api_" + token, false, nil, 401, 0},
		{"Truncated", "Bearer " + token[:len(token)-1], false, nil, 401, 0},
		{"Uppercase", "Bearer " + auth.GitHubActionsTokenPrefix + strings.Repeat("A", 64), false, nil, 401, 0},
		{"NonHex", "Bearer " + token[:len(token)-1] + "g", false, nil, 401, 0},
		{"Oversized", "Bearer " + token + strings.Repeat("0", auth.MaxTokenLength), false, nil, 401, 0},
		{"Revoked", "Bearer " + token, false, sql.ErrNoRows, 401, 1},
		{"Storage", "Bearer " + token, false, errors.New("private storage detail"), 500, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &actionsTestStore{err: tc.err}
			middleware := AuthMiddlewareWithGitHubActions(service, store, audience)
			if tc.disabled {
				middleware = AuthMiddleware(service, store)
			}
			handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				principal := GetServiceAccount(r)
				if principal == nil || principal.ID != 1<<32 || principal.Organization.OrgID != 12 || GetClaims(r) != nil {
					t.Fatal("expected only a service identity")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", tc.header)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.status || store.calls != tc.calls {
				t.Fatalf("status %d, lookups %d", rec.Code, store.calls)
			}
			if store.calls > 0 && (store.hash != auth.TokenHash(token) || store.audience != audience) {
				t.Fatal("lookup must pass the complete bearer digest and configured audience")
			}
			for _, secret := range []string{token, auth.TokenHash(token), "private storage detail"} {
				if strings.Contains(rec.Body.String(), secret) {
					t.Fatal("response exposed sensitive data")
				}
			}
		})
	}
}
