package handlers

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/db"
)

func decodeAppControl(w http.ResponseWriter, r *http.Request, dest any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	return decoder.Decode(dest) == nil && decoder.Decode(new(any)) == io.EOF
}

func appAccessFromPath(w http.ResponseWriter, r *http.Request, store db.Store, manage bool) (*db.AppRow, bool) {
	id, err := parseUUID(chi.URLParam(r, "appId"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return nil, false
	}
	return requireAppAccess(w, r, store, id, manage)
}

func requireActiveApp(store db.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			app, ok := appAccessFromPath(w, r, store, true)
			if !ok {
				return
			}
			if app.ArchivedAt.Valid {
				respondCodedError(w, http.StatusForbidden, "app_archived", "App is archived")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (h *AppHandler) ArchiveApp(w http.ResponseWriter, r *http.Request) {
	h.setArchived(w, r, true)
}

func (h *AppHandler) UnarchiveApp(w http.ResponseWriter, r *http.Request) {
	h.setArchived(w, r, false)
}

func (h *AppHandler) setArchived(w http.ResponseWriter, r *http.Request, archived bool) {
	app, ok := appAccessFromPath(w, r, h.DB, true)
	if !ok {
		return
	}
	err := h.DB.SetAppArchived(r.Context(), app.ID, app.OrganizationID, archived)
	if db.NoRow(err) {
		respondCodedError(w, http.StatusNotFound, "app_not_found", "App not found")
		return
	}
	if err != nil {
		code := "apps_archive_error"
		if !archived {
			code = "apps_unarchive_error"
		}
		respondCodedError(w, http.StatusFailedDependency, code, "Failed to update app archive status")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type platformProduction struct {
	Setting string `json:"setting"`
	Source  string `json:"source,omitempty"`
}

func productionAnswer(setting string) platformProduction {
	answer := platformProduction{Setting: setting}
	// The self-hosted server has no store feed. An active release alone
	// provides no evidence that the App Store or Google Play published it.
	if setting == "production" {
		answer.Source = "user"
	}
	return answer
}

func (h *AppHandler) productionRelease(w http.ResponseWriter, r *http.Request, manage bool) (int, bool) {
	app, ok := appAccessFromPath(w, r, h.DB, manage)
	if !ok {
		return 0, false
	}
	id, err := parseIntParam(r, "releaseId")
	if err != nil {
		respondCodedError(w, 400, "release_id_malformed", "Invalid release ID")
		return 0, false
	}
	release, err := h.DB.GetReleaseByID(r.Context(), id)
	switch {
	case db.NoRow(err):
		respondCodedError(w, 404, "release_not_found", "Release not found")
	case err != nil:
		respondCodedError(w, 424, "release_lookup_error", "Failed to look up release")
	case release.AppID != app.ID:
		respondCodedError(w, 400, "release_app_mismatch", "Release does not belong to this app")
	default:
		return id, true
	}
	return 0, false
}

func (h *AppHandler) GetReleaseProduction(w http.ResponseWriter, r *http.Request) {
	id, ok := h.productionRelease(w, r, false)
	if !ok {
		return
	}
	settings, err := h.DB.GetReleaseProduction(r.Context(), id)
	if err != nil {
		respondCodedError(w, 424, "release_production_database_error", "Failed to read production settings")
		return
	}
	result := make(map[string]platformProduction, len(settings))
	for platform, setting := range settings {
		result[platform] = productionAnswer(setting)
	}
	respondJSON(w, http.StatusOK, result)
}

func (h *AppHandler) SetReleasePlatformProduction(w http.ResponseWriter, r *http.Request) {
	id, ok := h.productionRelease(w, r, true)
	if !ok {
		return
	}
	platform := chi.URLParam(r, "platform")
	if platform != "ios" && platform != "android" {
		respondCodedError(w, 400, "release_production_bad_platform", "Platform must be ios or android")
		return
	}
	var req struct {
		Setting string `json:"setting"`
	}
	if !decodeAppControl(w, r, &req) ||
		(req.Setting != "automatic" && req.Setting != "production" && req.Setting != "not_production") {
		respondCodedError(w, 400, "release_production_bad_request", "Set setting to automatic, production or not_production")
		return
	}
	err := h.DB.SetReleasePlatformProduction(r.Context(), id, platform, req.Setting)
	if serviceAccessDenied(w, err) {
		return
	}
	if db.NoRow(err) {
		respondCodedError(w, 404, "release_production_platform_not_found", "Release has no such platform")
		return
	}
	if err != nil {
		respondCodedError(w, 424, "release_production_write_error", "Failed to save production setting")
		return
	}
	respondJSON(w, http.StatusOK, productionAnswer(req.Setting))
}
