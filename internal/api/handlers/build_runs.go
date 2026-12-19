package handlers

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/db"
)

var buildDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validBuildRun(b db.BuildRun) bool {
	if strings.TrimSpace(b.RunID) == "" || !buildPlatform(b.Platform) || b.StartedAt.IsZero() || b.DryRun == nil || b.Duration == nil || *b.Duration < 0 ||
		b.Command != "release" && b.Command != "patch" || b.Outcome != "succeeded" && b.Outcome != "failed" || b.ReleaseID != nil && *b.ReleaseID < 1 || b.PatchID != nil && (*b.PatchID < 1 || b.Command != "patch") {
		return false
	}
	switch b.Reason {
	case "":
	case "link_percentage", "asset_diffs", "asset_limit_exceeded", "native_diffs", "build_flag_diffs", "build_failed", "release_incompatible", "server_rejected", "upload_failed", "canceled", "other":
		if b.Outcome != "failed" {
			return false
		}
	default:
		return false
	}
	if f := b.Flags; f != nil {
		if f.Count == nil || f.Defines == nil || *f.Count != len(f.Defines) || f.Target != nil && !buildDigest.MatchString(*f.Target) {
			return false
		}
		for _, hash := range f.Defines {
			if !buildDigest.MatchString(hash) {
				return false
			}
		}
	}
	if len(b.Artifacts) > 1 {
		return false
	}
	if len(b.Artifacts) == 1 {
		a := b.Artifacts[0]
		if b.Command != "patch" || a.Kind != "debug_bundle" || a.Size < 1 || a.Size > 1<<30 {
			return false
		}
	}
	return true
}

func (h buildHandler) createRun(w http.ResponseWriter, r *http.Request) {
	app, ok := appAccessFromPath(w, r, h.db, true)
	if !ok {
		return
	}
	var run db.BuildRun
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if decodePatchMutation(r, &run, false) != nil || !validBuildRun(run) {
		buildFailure(w, 400, "build_run_malformed_request_body")
		return
	}
	var sharedBy *string
	var upload *db.BuildUpload
	var url string
	if len(run.Artifacts) > 0 {
		reason := ""
		if run.ShareDebugInfo {
			reason = "flag"
		} else if run.Outcome == "failed" {
			enabled, err := h.db.GetSetting(r.Context(), fmt.Sprintf("organization.%d.share_debug_info", app.OrganizationID))
			if err == nil && enabled == "true" {
				reason = "setting"
			}
		}
		if reason != "" {
			sharedBy = &reason
			upload = &db.BuildUpload{OrganizationID: app.OrganizationID, AppID: app.ID, Kind: "debug_bundle", Platform: run.Platform, Size: run.Artifacts[0].Size}
			url = h.session(upload)
		}
	}
	var actor int
	if claims := middleware.GetClaims(r); claims != nil {
		actor = claims.UserID
	}
	id, err := h.db.BuildAssets().RecordRun(r.Context(), app.ID, app.OrganizationID, actor, run, upload, sharedBy)
	if err != nil {
		buildRunError(w, err, "build_run_create_error")
		return
	}
	response := map[string]any{"id": id}
	if upload != nil {
		response["artifact_uploads"] = []map[string]any{{"id": upload.ID, "kind": upload.Kind, "shared_by": *sharedBy, "upload_url": url}}
	}
	respondJSON(w, 201, response)
}

func buildRunError(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, db.ErrRunMissing), errors.Is(err, db.ErrRunRelease), errors.Is(err, db.ErrRunPatch):
		buildFailure(w, 404, err.Error())
	case errors.Is(err, db.ErrRunPlatform), errors.Is(err, db.ErrRunIneligible), errors.Is(err, db.ErrRunLinked):
		buildFailure(w, 409, err.Error())
	default:
		buildFailure(w, 424, fallback)
	}
}

func (h buildHandler) linkRun(w http.ResponseWriter, r *http.Request) {
	app, ok := appAccessFromPath(w, r, h.db, true)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "buildRunId"), 10, 64)
	var body struct {
		ReleaseID int `json:"release_id"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err != nil || id < 1 || decodePatchMutation(r, &body, false) != nil || body.ReleaseID < 1 {
		buildFailure(w, 400, "build_run_malformed_request_body")
		return
	}
	if err = h.db.BuildAssets().LinkRun(r.Context(), app.ID, app.OrganizationID, id, body.ReleaseID); err != nil {
		buildRunError(w, err, "build_run_update_error")
		return
	}
	w.WriteHeader(204)
}

func (h buildHandler) history(w http.ResponseWriter, r *http.Request) {
	app, ok := appAccessFromPath(w, r, h.db, false)
	if !ok {
		return
	}
	before := int64(math.MaxInt64)
	if raw := r.URL.Query().Get("before"); raw != "" {
		var err error
		before, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || before < 1 {
			buildFailure(w, 400, "build_run_invalid_cursor")
			return
		}
	}
	runs, err := h.db.BuildAssets().History(r.Context(), app.ID, app.OrganizationID, before)
	if err != nil {
		buildFailure(w, 424, "build_run_history_error")
		return
	}
	respondJSON(w, 200, map[string]any{"runs": runs})
}
