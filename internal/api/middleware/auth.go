package middleware

import (
	"context"
	"net/http"

	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
)

type contextKey string

const (
	// ClaimsKey is the context key for auth claims.
	ClaimsKey         contextKey = "auth_claims"
	serviceAccountKey contextKey = "service_account"
)

// AuthMiddleware resolves a human or service identity for this request.
func AuthMiddleware(authService *auth.Service, store db.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			invalid := func(err error) {
				if err != nil && !db.NoRow(err) {
					http.Error(w, `{"message":"Could not check credentials"}`, http.StatusInternalServerError)
					return
				}
				http.Error(w, `{"message":"Invalid or expired token"}`, http.StatusUnauthorized)
			}
			claims, keyHash, err := authService.ParseBearer(r.Header.Get("Authorization"))
			if err != nil {
				invalid(nil)
				return
			}
			if keyHash != "" {
				principal, err := store.UseAPIKey(r.Context(), keyHash)
				if err != nil {
					invalid(err)
					return
				}
				if principal.Service != nil {
					ctx := db.WithServiceOrganization(r.Context(), principal.Service.Organization.OrgID)
					ctx = context.WithValue(ctx, serviceAccountKey, principal.Service)
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				claims = &auth.Claims{UserID: principal.UserID, PresentedAsKey: true}
			} else if claims.SessionID != "" {
				session, err := store.UseSession(r.Context(), claims.UserID, claims.SessionID)
				if err != nil {
					invalid(err)
					return
				}
				claims.Origin = session.Origin
			}
			user, err := store.GetUserByID(r.Context(), claims.UserID)
			if err != nil {
				invalid(err)
				return
			}
			if !user.EmailVerified {
				http.Error(w, `{"message":"Email verification required"}`, http.StatusForbidden)
				return
			}
			readProfile := r.Method == http.MethodGet && r.URL.Path == "/api/v1/users/me"
			changePassword := r.Method == http.MethodPatch && r.URL.Path == "/api/v1/users/me/password"
			if keyHash != "" {
				claims.Email = user.Email
			}
			if changePassword && claims.PresentedAsKey {
				http.Error(w, `{"message":"Sign in to change your password"}`, http.StatusForbidden)
				return
			}
			if user.MustChangePassword && !readProfile && !changePassword {
				http.Error(w, `{"message":"Password change required"}`, http.StatusForbidden)
				return
			}

			ctx := context.WithValue(r.Context(), ClaimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// GetClaims extracts auth claims from the request context.
func GetClaims(r *http.Request) *auth.Claims {
	claims, ok := r.Context().Value(ClaimsKey).(*auth.Claims)
	if !ok {
		return nil
	}
	return claims
}

// GetServiceAccount returns the authenticated service principal, if any.
func GetServiceAccount(r *http.Request) *db.ServicePrincipal {
	principal, _ := r.Context().Value(serviceAccountKey).(*db.ServicePrincipal)
	return principal
}
