package handlers

import (
	"errors"
	"net/http"
	"slices"

	"github.com/google/uuid"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/db"
)

var requireHuman = allowServiceRoles()

func allowServiceRoles(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			service := middleware.GetServiceAccount(r)
			if service != nil && !slices.Contains(roles, service.Organization.Role) {
				respondError(w, http.StatusForbidden, "Service account access denied", nil)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func serviceAccessDenied(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, db.ErrServiceOrganization) {
		return false
	}
	respondError(w, http.StatusForbidden, "Service account access denied", nil)
	return true
}

func requireAppAccess(w http.ResponseWriter, r *http.Request, store db.Store, appID uuid.UUID, manage bool) (*db.AppRow, bool) {
	if middleware.GetClaims(r) == nil && middleware.GetServiceAccount(r) == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return nil, false
	}
	app, err := store.GetAppByID(r.Context(), appID)
	if db.NoRow(err) {
		respondCodedError(w, http.StatusNotFound, "app_not_found", "App not found")
		return nil, false
	}
	if err != nil {
		respondCodedError(w, http.StatusFailedDependency, "app_lookup_error", "Failed to look up app")
		return nil, false
	}
	if canAccessOrganization(r, store, app.OrganizationID, manage) {
		return app, true
	}
	if manage {
		respondError(w, http.StatusForbidden, "Organization admin access required", nil)
	} else {
		respondError(w, http.StatusForbidden, "Organization access required", nil)
	}
	return nil, false
}

func canAccessOrganization(r *http.Request, store db.Store, orgID int, manage bool) bool {
	if service := middleware.GetServiceAccount(r); service != nil {
		org := service.Organization
		return org.OrgID == orgID && (org.Role == "developer" || org.Role == "appManager" || !manage && org.Role == "viewer")
	}
	claims := middleware.GetClaims(r)
	if claims == nil {
		return false
	}
	userID := claims.UserID
	user, _ := store.GetUserByID(r.Context(), userID)
	if user != nil && user.IsAdmin {
		return true
	}
	role, err := store.GetOrganizationRole(r.Context(), userID, orgID)
	if err != nil {
		return false
	}
	if manage {
		return role == "admin"
	}
	return role != ""
}
