package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
)

// UserHandler handles user-related API endpoints.
type UserHandler struct {
	DB      db.Store
	BaseURL string
}

// GetCurrentUser handles GET /api/v1/users/me
func (h *UserHandler) GetCurrentUser(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}

	user, err := h.DB.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		respondError(w, http.StatusNotFound, "User not found", nil)
		return
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"id":                      user.ID,
		"email":                   user.Email,
		"display_name":            user.Name,
		"email_verified":          user.EmailVerified,
		"is_admin":                user.IsAdmin,
		"must_change_password":    user.MustChangePassword,
		"jwt_issuer":              strings.TrimRight(h.BaseURL, "/") + "/auth",
		"has_active_subscription": false,
		"stripe_customer_id":      nil,
		"patch_overage_limit":     nil,
	})
}

func (h *UserHandler) BillingUnavailable(w http.ResponseWriter, r *http.Request) {
	respondCodedError(w, http.StatusNotImplemented, "billing_unavailable", "Billing is unavailable on this self-hosted server.")
}

func accountRequest(w http.ResponseWriter, r *http.Request, errorCode string) (map[string]any, bool) {
	var fields map[string]any
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if err := decoder.Decode(&fields); err != nil || fields == nil || decoder.Decode(new(any)) != io.EOF {
		respondCodedError(w, http.StatusBadRequest, errorCode, "Expected a JSON object.")
		return nil, false
	}
	return fields, true
}

func (h *UserHandler) UpdateCurrentUser(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}

	fields, ok := accountRequest(w, r, "user_update_error")
	if !ok {
		return
	}
	// Reject mixed requests before saving the name. A billing change must
	// never appear to succeed on a server without a billing provider.
	for field, value := range fields {
		switch field {
		case "display_name":
		case "remove_overage_spend_cap":
			if value == false {
				continue
			}
			fallthrough
		case "patch_overage_enabled", "app_overage_enabled", "overage_spend_cap_cents", "patch_overage_limit", "remove_patch_overage_limit":
			h.BillingUnavailable(w, r)
			return
		default:
			respondCodedError(w, http.StatusBadRequest, "user_update_error", "Unknown profile field.")
			return
		}
	}
	if value, present := fields["display_name"]; present {
		name, ok := value.(string)
		if !ok {
			respondCodedError(w, http.StatusBadRequest, "user_update_error", "Display name must be a string.")
			return
		}
		if utf8.RuneCountInString(name) > 256 || strings.ContainsRune(name, '\x00') {
			respondCodedError(w, http.StatusBadRequest, "user_update_display_name_invalid", "Use at most 256 characters and omit null characters.")
			return
		}
		err := h.DB.UpdateUserDisplayName(r.Context(), claims.UserID, name)
		if db.NoRow(err) {
			respondCodedError(w, http.StatusNotFound, "user_get_user_not_found", "User not found.")
			return
		}
		if err != nil {
			respondCodedError(w, http.StatusFailedDependency, "user_update_error", "Could not update the display name.")
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *UserHandler) GetNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	enabled, err := h.DB.EmailNotificationsEnabled(r.Context(), claims.UserID)
	if err != nil {
		respondCodedError(w, http.StatusFailedDependency, "user_get_notification_preferences_error", "Could not read notification preferences.")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"preferences": map[string]bool{"are_email_notifications_enabled": enabled}})
}

func (h *UserHandler) UpdateNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	const code = "user_patch_notification_preferences_error"
	fields, ok := accountRequest(w, r, code)
	if !ok {
		return
	}
	value, present := fields["are_email_notifications_enabled"]
	if len(fields) > 1 || !present && len(fields) != 0 {
		respondCodedError(w, http.StatusBadRequest, code, "Unknown notification preference.")
		return
	}
	if value != nil {
		enabled, ok := value.(bool)
		if !ok {
			respondCodedError(w, http.StatusBadRequest, code, "Email notifications must be true, false or null.")
			return
		}
		if err := h.DB.SetEmailNotificationsEnabled(r.Context(), claims.UserID, enabled); err != nil {
			respondCodedError(w, http.StatusFailedDependency, code, "Could not save notification preferences.")
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// UpdatePassword handles PATCH /api/v1/users/me/password
func (h *AuthHandler) UpdatePassword(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeStrict(r, w, &req) || len(req.NewPassword) < 6 || len(req.NewPassword) > 72 {
		respondError(w, http.StatusBadRequest, "Enter a new password of 6 to 72 bytes.", nil)
		return
	}
	lock := h.loginLock(claims.UserID)
	lock.Lock()
	defer lock.Unlock()
	user, err := h.DB.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		respondError(w, http.StatusNotFound, "User not found", nil)
		return
	}
	if !user.MustChangePassword && !h.verifyCurrentPasswordLocked(w, user, req.CurrentPassword) {
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to hash password", nil)
		return
	}
	if err := h.DB.UpdateUserPasswordIfCurrent(r.Context(), user.ID, user.PasswordHash, hash); errors.Is(err, db.ErrAccountChanged) {
		respondError(w, http.StatusConflict, "Your password changed. Enter your current password and try again.", nil)
		return
	} else if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to update password", nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// CreateUser handles POST /api/v1/users
func (h *UserHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}

	var req models.CreateUserRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}

	// Registration already created the account during sign-in.
	user, err := h.DB.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		respondError(w, http.StatusNotFound, "User not found", nil)
		return
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"id":           user.ID,
		"email":        user.Email,
		"name":         user.Name,
		"display_name": user.Name,
		"created_at":   user.CreatedAt,
	})
}

// OrganizationHandler handles organization-related API endpoints.
type OrganizationHandler struct {
	DB db.Store
}

// The self-hosted permission checks grant writes only to admins. The CLI
// does not recognize the local read-only role named "member".
func organizationWireRole(role string) string {
	if role == "admin" {
		return "admin"
	}
	return "viewer"
}

func (h *OrganizationHandler) GetOrganizationApps(w http.ResponseWriter, r *http.Request) {
	if middleware.GetClaims(r) == nil && middleware.GetServiceAccount(r) == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	orgID, err := strconv.Atoi(chi.URLParam(r, "orgId"))
	if err != nil || orgID < 1 {
		respondCodedError(w, http.StatusBadRequest, "organization_id_malformed", "Invalid organization ID.")
		return
	}
	if !canAccessOrganization(r, h.DB, orgID, false) {
		respondCodedError(w, http.StatusForbidden, "organization_access_denied", "Organization access required.")
		return
	}
	apps, err := h.DB.GetAppsByOrganization(r.Context(), orgID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to fetch organization apps", nil)
		return
	}
	respondAppList(w, r, h.DB, apps)
}

// GetOrganizations handles GET /api/v1/organizations
func (h *OrganizationHandler) GetOrganizations(w http.ResponseWriter, r *http.Request) {
	var orgs []db.OrgMembershipRow
	service := middleware.GetServiceAccount(r)
	if service != nil {
		orgs = []db.OrgMembershipRow{service.Organization}
	} else if claims := middleware.GetClaims(r); claims != nil {
		var err error
		orgs, err = h.DB.GetOrganizationsByUserID(r.Context(), claims.UserID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "Failed to fetch organizations", nil)
			return
		}
	} else {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}

	result := make([]models.OrganizationMembership, 0, len(orgs))
	for _, o := range orgs {
		role := o.Role
		if service == nil {
			role = organizationWireRole(role)
		}
		result = append(result, models.OrganizationMembership{
			Organization: models.Organization{
				ID:               o.OrgID,
				Name:             o.OrgName,
				OrganizationType: o.OrgType,
				CreatedAt:        o.CreatedAt.Time,
				UpdatedAt:        o.UpdatedAt.Time,
			},
			Role: role,
		})
	}
	if page, ok := pagedList(w, r, "organizations", result); ok {
		respondJSON(w, http.StatusOK, page)
	}
}

func (h *OrganizationHandler) CreateOrganization(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	var req struct {
		Name string `json:"name"`
		Type string `json:"organization_type"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}
	if req.Type == "" {
		req.Type = "team"
	}
	orgID, err := h.DB.CreateOrganization(r.Context(), req.Name, req.Type)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to create organization", strPtr(err.Error()))
		return
	}
	if err := h.DB.AddUserToOrganization(r.Context(), claims.UserID, orgID, "admin"); err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to add organization owner", nil)
		return
	}
	orgs, err := h.DB.GetOrganizationsByUserID(r.Context(), claims.UserID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to fetch created organization", nil)
		return
	}
	for _, org := range orgs {
		if org.OrgID == orgID {
			respondJSON(w, http.StatusCreated, models.Organization{ID: org.OrgID, Name: org.OrgName, OrganizationType: org.OrgType, CreatedAt: org.CreatedAt.Time, UpdatedAt: org.UpdatedAt.Time})
			return
		}
	}
	respondError(w, http.StatusInternalServerError, "Created organization not found", nil)
}

func (h *OrganizationHandler) UpdateOrganization(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	orgID, err := strconv.Atoi(chi.URLParam(r, "orgId"))
	if err != nil || orgID < 1 {
		respondCodedError(w, http.StatusBadRequest, "organization_id_malformed", "Invalid organization ID.")
		return
	}
	role, err := h.DB.GetOrganizationRole(r.Context(), claims.UserID, orgID)
	switch {
	case db.NoRow(err):
		respondCodedError(w, http.StatusNotFound, "organization_membership_guard_error", "Organization not found.")
		return
	case err != nil:
		respondCodedError(w, http.StatusFailedDependency, "organization_membership_guard_error", "Could not check organization membership.")
		return
	case role != "admin":
		respondCodedError(w, http.StatusForbidden, "organization_access_denied", "Organization admin access required.")
		return
	}
	fields, ok := accountRequest(w, r, "organization_patch_error")
	if !ok {
		return
	}
	name, ok := fields["name"].(string)
	if !ok || len(fields) != 1 || strings.ContainsRune(name, '\x00') {
		respondCodedError(w, http.StatusBadRequest, "organization_patch_error", "Expected an organization name.")
		return
	}
	if strings.TrimSpace(name) == "" {
		respondCodedError(w, http.StatusBadRequest, "organization_name_blank", "Enter an organization name.")
		return
	}
	err = h.DB.RenameOrganization(r.Context(), claims.UserID, orgID, name)
	if db.NoRow(err) {
		respondCodedError(w, http.StatusNotFound, "organization_membership_guard_error", "Organization not found.")
		return
	}
	if err != nil {
		respondCodedError(w, http.StatusFailedDependency, "organization_patch_error", "Could not rename the organization.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *OrganizationHandler) ListOrganizationUsers(w http.ResponseWriter, r *http.Request) {
	orgID, ok := h.requireOrgAdmin(w, r)
	if !ok {
		return
	}
	users, err := h.DB.ListOrganizationUsers(r.Context(), orgID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to fetch organization users", nil)
		return
	}
	result := make([]map[string]interface{}, 0, len(users))
	for _, u := range users {
		result = append(result, map[string]interface{}{
			"user": map[string]any{"id": u.ID, "email": u.Email, "display_name": u.Name},
			"role": organizationWireRole(u.Role),
			// The dashboard still reads the flat fields.
			"id": u.ID, "email": u.Email, "name": u.Name,
			"email_verified": u.EmailVerified, "is_admin": u.IsAdmin,
			"created_at": u.CreatedAt.Format("2006-01-02T15:04:05Z"),
		})
	}
	if page, ok := pagedList(w, r, "users", result); ok {
		respondJSON(w, http.StatusOK, page)
	}
}

func (h *OrganizationHandler) AddOrganizationUser(w http.ResponseWriter, r *http.Request) {
	orgID, ok := h.requireOrgAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}
	if req.Role == "" {
		req.Role = "member"
	}
	user, err := h.DB.GetUserByEmail(r.Context(), req.Email)
	if err != nil {
		respondError(w, http.StatusNotFound, "User not found", strPtr("Create the user first, then add them to the organization."))
		return
	}
	if err := h.DB.AddUserToOrganization(r.Context(), user.ID, orgID, req.Role); err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to add user to organization", nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *OrganizationHandler) requireOrgAdmin(w http.ResponseWriter, r *http.Request) (int, bool) {
	claims := middleware.GetClaims(r)
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return 0, false
	}
	orgID, err := strconv.Atoi(chi.URLParam(r, "orgId"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid organization ID", nil)
		return 0, false
	}
	user, _ := h.DB.GetUserByID(r.Context(), claims.UserID)
	role, err := h.DB.GetOrganizationRole(r.Context(), claims.UserID, orgID)
	if err != nil || (role != "admin" && (user == nil || !user.IsAdmin)) {
		respondError(w, http.StatusForbidden, "Organization admin access required", nil)
		return 0, false
	}
	return orgID, true
}
