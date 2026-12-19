package handlers

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
)

// strPtr returns a pointer to a string.
func strPtr(s string) *string {
	return &s
}

// intPtr returns a pointer to an int.
func intPtr(i int) *int {
	return &i
}

// AppHandler handles app-related API endpoints.
type AppHandler struct {
	DB db.Store
}

// GetApp handles GET /api/v1/apps/{appId}.
func (h *AppHandler) GetApp(w http.ResponseWriter, r *http.Request) {
	app, ok := appAccessFromPath(w, r, h.DB, false)
	if !ok {
		return
	}
	platforms, err := h.DB.AppPlatforms(r.Context(), []uuid.UUID{app.ID})
	if err != nil {
		respondError(w, 500, "Failed to fetch app platforms", nil)
		return
	}
	respondJSON(w, http.StatusOK, appMetadata(app, platforms[app.ID]))
}

func appMetadata(app *db.AppRow, platforms []string) models.AppMetadata {
	if platforms == nil {
		platforms = []string{}
	}
	return models.AppMetadata{
		AppID:                 app.ID.String(),
		OrganizationID:        app.OrganizationID,
		DisplayName:           app.DisplayName,
		CreatedAt:             app.CreatedAt.Time,
		UpdatedAt:             app.UpdatedAt.Time,
		ArchivedAt:            app.ArchivedAt.Ptr(),
		CrashReportingEnabled: app.CrashReportingEnabled,
		Platforms:             platforms,
		LatestReleases:        map[string]models.LatestRelease{},
		PendingReleases:       map[string]models.PendingRelease{},
	}
}

// GetApps handles GET /api/v1/apps
func (h *AppHandler) GetApps(w http.ResponseWriter, r *http.Request) {
	var apps []db.AppRow
	var err error
	if service := middleware.GetServiceAccount(r); service != nil {
		apps, err = h.DB.GetAppsByOrganization(r.Context(), service.Organization.OrgID)
	} else if claims := middleware.GetClaims(r); claims != nil {
		apps, err = h.DB.GetAppsByUserID(r.Context(), claims.UserID)
	} else {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to fetch apps", nil)
		return
	}

	respondAppList(w, r, h.DB, apps)
}

func respondAppList(w http.ResponseWriter, r *http.Request, store db.Store, apps []db.AppRow) {
	q := r.URL.Query()
	organizationList := chi.URLParam(r, "orgId") != ""
	var platform, search, order, direction string
	if organizationList {
		platform, search = q.Get("platform"), strings.ToLower(q.Get("q"))
		switch platform {
		case "", "android", "ios", "linux", "macos", "windows":
		default:
			respondCodedError(w, 400, "invalid_platform", "Unknown release platform")
			return
		}
		order, direction = q.Get("sort"), q.Get("direction")
		if order == "" {
			order = "updated"
		}
		if direction == "" {
			direction = "desc"
			if order == "name" {
				direction = "asc"
			}
		}
		if (order != "name" && order != "updated" && order != "created") || (direction != "asc" && direction != "desc") {
			respondCodedError(w, 400, "invalid_sort", "Invalid app sort or direction")
			return
		}
	}
	if q.Get("includeArchived") != "true" {
		apps = slices.DeleteFunc(apps, func(a db.AppRow) bool { return a.ArchivedAt.Valid })
	}
	ids := make([]uuid.UUID, len(apps))
	for i, app := range apps {
		ids[i] = app.ID
	}
	platforms, err := store.AppPlatforms(r.Context(), ids)
	if err != nil {
		respondError(w, 500, "Failed to fetch app platforms", nil)
		return
	}
	result := make([]models.AppMetadata, 0, len(apps))
	available := make(map[string]bool)
	for i := range apps {
		app := &apps[i]
		for _, p := range platforms[app.ID] {
			available[p] = true
		}
		if platform != "" && !slices.Contains(platforms[app.ID], platform) {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(app.DisplayName), search) {
			continue
		}
		result = append(result, appMetadata(app, platforms[app.ID]))
	}
	if organizationList {
		slices.SortFunc(result, func(a, b models.AppMetadata) int {
			var diff int
			switch order {
			case "name":
				diff = strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName))
			case "created":
				diff = a.CreatedAt.Compare(b.CreatedAt)
			case "updated":
				diff = a.UpdatedAt.Compare(b.UpdatedAt)
			}
			if diff == 0 {
				return strings.Compare(a.AppID, b.AppID)
			}
			if direction == "desc" {
				return -diff
			}
			return diff
		})
	}
	page, ok := pagedList(w, r, "apps", result)
	if !ok {
		return
	}
	if !organizationList {
		delete(page, "total_count")
	} else if _, paginated := page["total_count"]; paginated {
		page["platforms"] = slices.Sorted(maps.Keys(available))
		if len(available) == 0 {
			page["platforms"] = []string{}
		}
	}
	respondJSON(w, http.StatusOK, page)
}

func (h *AppHandler) UpdateApp(w http.ResponseWriter, r *http.Request) {
	app, ok := appAccessFromPath(w, r, h.DB, true)
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !decodeAppControl(w, r, &req) {
		respondCodedError(w, 400, "apps_patch_error", "Invalid request body")
		return
	}
	if strings.TrimSpace(req.Name) == "" || utf8.RuneCountInString(req.Name) > 256 {
		respondCodedError(w, 400, "apps_patch_invalid_display_name", "Enter an app name between 1 and 256 characters")
		return
	}
	if err := h.DB.RenameApp(r.Context(), app.ID, app.OrganizationID, req.Name); db.NoRow(err) {
		respondCodedError(w, 404, "app_not_found", "App not found")
		return
	} else if err != nil {
		respondCodedError(w, 500, "apps_patch_error", "Failed to rename app")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// CreateApp handles POST /api/v1/apps
func (h *AppHandler) CreateApp(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	service := middleware.GetServiceAccount(r)
	if claims == nil && service == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}

	var req models.CreateAppRequest
	if service != nil {
		req.OrganizationID = service.Organization.OrgID
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}

	if service == nil && req.OrganizationID == 0 {
		// Default to user's first organization
		orgs, err := h.DB.GetOrganizationsByUserID(r.Context(), claims.UserID)
		if err != nil || len(orgs) == 0 {
			// Create a default org
			orgID, err := h.DB.CreateOrganization(r.Context(), claims.Email+"'s Org", "team")
			if err != nil {
				respondError(w, http.StatusInternalServerError, "Failed to create organization", nil)
				return
			}
			h.DB.AddUserToOrganization(r.Context(), claims.UserID, orgID, "admin")
			req.OrganizationID = orgID
		} else {
			req.OrganizationID = orgs[0].OrgID
		}
	}
	if !h.canManageOrganization(r, req.OrganizationID) {
		respondError(w, http.StatusForbidden, "Organization admin access required", nil)
		return
	}

	app, err := h.DB.CreateApp(r.Context(), req.OrganizationID, req.DisplayName)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to create app", strPtr(err.Error()))
		return
	}

	// Auto-create default "stable" channel
	_, err = h.DB.CreateChannel(r.Context(), app.ID, "stable")
	if err != nil {
		// Log but don't fail; channel creation is best-effort for compat
	}

	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"id":           app.ID.String(),
		"display_name": app.DisplayName,
		"created_at":   app.CreatedAt,
		"updated_at":   app.UpdatedAt,
	})
}

// DeleteApp handles DELETE /api/v1/apps/{appId}
func (h *AppHandler) DeleteApp(w http.ResponseWriter, r *http.Request) {
	if middleware.GetClaims(r) == nil && middleware.GetServiceAccount(r) == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	appID := chi.URLParam(r, "appId")
	id, err := parseUUID(appID)
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	app, err := h.DB.GetAppByID(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusNotFound, "App not found", nil)
		return
	}
	if !h.canManageOrganization(r, app.OrganizationID) {
		respondError(w, http.StatusForbidden, "Organization admin access required", nil)
		return
	}

	if err := h.DB.DeleteApp(r.Context(), id, app.OrganizationID); db.NoRow(err) {
		respondCodedError(w, http.StatusNotFound, "app_not_found", "App not found")
		return
	} else if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to delete app", nil)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *AppHandler) TransferApp(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r)
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	appID := chi.URLParam(r, "appId")
	id, err := parseUUID(appID)
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	var req struct {
		OrganizationID int `json:"organization_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}
	app, err := h.DB.GetAppByID(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusNotFound, "App not found", nil)
		return
	}
	if !h.canManageOrganization(r, app.OrganizationID) || !h.canManageOrganization(r, req.OrganizationID) {
		respondError(w, http.StatusForbidden, "Organization admin access required", nil)
		return
	}
	if err := h.DB.UpdateAppOrganization(r.Context(), id, app.OrganizationID, req.OrganizationID); db.NoRow(err) {
		respondCodedError(w, http.StatusNotFound, "app_not_found", "App not found")
		return
	} else if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to transfer app", strPtr(err.Error()))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *AppHandler) canManageOrganization(r *http.Request, orgID int) bool {
	return canAccessOrganization(r, h.DB, orgID, true)
}

// ChannelHandler handles channel-related API endpoints.
type ChannelHandler struct {
	DB db.Store
}

// GetChannels handles GET /api/v1/apps/{appId}/channels
func (h *ChannelHandler) GetChannels(w http.ResponseWriter, r *http.Request) {
	appID := chi.URLParam(r, "appId")
	id, err := parseUUID(appID)
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, id, false); !ok {
		return
	}

	channels, err := h.DB.GetChannelsByAppID(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to fetch channels", nil)
		return
	}

	var result []models.Channel
	for _, c := range channels {
		result = append(result, models.Channel{
			ID:    c.ID,
			AppID: c.AppID,
			Name:  c.Name,
		})
	}

	respondJSON(w, http.StatusOK, result)
}

// CreateChannel handles POST /api/v1/apps/{appId}/channels
func (h *ChannelHandler) CreateChannel(w http.ResponseWriter, r *http.Request) {
	appID := chi.URLParam(r, "appId")
	id, err := parseUUID(appID)
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, id, true); !ok {
		return
	}

	var req models.CreateChannelRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}

	channel, err := h.DB.CreateChannel(r.Context(), id, req.Channel)
	if serviceAccessDenied(w, err) {
		return
	}
	if err != nil {
		respondError(w, http.StatusConflict, "Channel already exists", strPtr(err.Error()))
		return
	}

	respondJSON(w, http.StatusCreated, models.Channel{
		ID:    channel.ID,
		AppID: channel.AppID,
		Name:  channel.Name,
	})
}
