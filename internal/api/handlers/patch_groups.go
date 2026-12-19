package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
	"github.com/shorebird-server/internal/selection"
)

func patchGroupFailure(w http.ResponseWriter, err error) {
	if serviceAccessDenied(w, err) {
		return
	}
	var se selectionError
	switch {
	case errors.As(err, &se), errors.Is(err, db.ErrSelectionProtocol):
		selectionFailure(w, err)
	case errors.Is(err, db.ErrAppArchived):
		respondCodedError(w, 403, "app_archived", "App is archived")
	case errors.Is(err, db.ErrPatchGroupName):
		respondCodedError(w, 400, "invalid_patch_group_name", "Invalid patch group name")
	case errors.Is(err, db.ErrPatchGroupNotFound), errors.Is(err, db.ErrPatchGroupRelease), errors.Is(err, db.ErrPatchGroupMember):
		respondCodedError(w, 404, err.Error(), strings.ReplaceAll(err.Error(), "_", " "))
	case errors.Is(err, db.ErrPatchGroupLimit), errors.Is(err, db.ErrPatchGroupEmpty), errors.Is(err, db.ErrPatchGroupUnpatched), errors.Is(err, db.ErrPatchGroupDiffer), errors.Is(err, db.ErrPatchGroupNoChannel):
		respondCodedError(w, 409, err.Error(), strings.ReplaceAll(err.Error(), "_", " "))
	case db.PatchActionCode(err) != "":
		code := db.PatchActionCode(err)
		status := http.StatusConflict
		switch code {
		case "patch_rollback_unsupported":
			status = 422
		case "channel_not_found":
			status = 404
		case "patch_not_on_channel":
			code = "patch_group_not_on_channel"
		}
		respondCodedError(w, status, code, strings.ReplaceAll(code, "_", " "))
	default:
		respondError(w, 500, "Failed to process release or patch group", nil)
	}
}

type patchGroupResponse struct {
	ID        int              `json:"id"`
	AppID     uuid.UUID        `json:"app_id"`
	Name      string           `json:"name"`
	CreatedAt time.Time        `json:"created_at"`
	Releases  []models.Release `json:"releases"`
}

func (h *ReleaseHandler) groupAccess(w http.ResponseWriter, r *http.Request, manage bool) (uuid.UUID, string, bool) {
	appID, err := parseUUID(chi.URLParam(r, "appId"))
	if err != nil {
		respondError(w, 400, "Invalid app ID", nil)
		return uuid.Nil, "", false
	}
	if _, ok := requireAppAccess(w, r, h.DB, appID, manage); !ok {
		return uuid.Nil, "", false
	}
	name := chi.URLParam(r, "groupName")
	// Chi matches RawPath when present, including escaped separators.
	if r.URL.RawPath != "" {
		name, err = url.PathUnescape(name)
	}
	if err != nil || name != "" && !db.ValidPatchGroupName(name) {
		patchGroupFailure(w, db.ErrPatchGroupName)
		return uuid.Nil, "", false
	}
	return appID, name, true
}

func (h *ReleaseHandler) groupResponse(ctx context.Context, appID uuid.UUID, groups []db.PatchGroupRow) ([]patchGroupResponse, error) {
	result := make([]patchGroupResponse, 0, len(groups))
	if len(groups) == 0 {
		return result, nil
	}
	names, err := h.DB.ReleaseGroupNames(ctx, appID)
	if err != nil {
		return nil, err
	}
	for _, group := range groups {
		releases, err := h.releaseModels(ctx, group.Releases, names)
		if err != nil {
			return nil, err
		}
		result = append(result, patchGroupResponse{ID: group.ID, AppID: group.AppID, Name: group.Name, CreatedAt: group.CreatedAt.Time, Releases: releases})
	}
	return result, nil
}

func (h *ReleaseHandler) GetPatchGroups(w http.ResponseWriter, r *http.Request) {
	appID, _, ok := h.groupAccess(w, r, false)
	if !ok {
		return
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("per_page"))
	if err != nil || limit <= 0 {
		limit = 30
	}
	limit = min(100, limit)
	before := 0
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		raw, decodeErr := base64.RawURLEncoding.DecodeString(cursor)
		id, valid := strings.CutPrefix(string(raw), appID.String()+"/")
		value, parseErr := strconv.ParseInt(id, 10, 32)
		if decodeErr != nil || !valid || parseErr != nil || value <= 0 {
			respondCodedError(w, 400, "invalid_cursor", "Invalid patch group cursor")
			return
		}
		before = int(value)
	}
	rows, err := h.DB.GetPatchGroups(r.Context(), appID, "", before, limit+1)
	if err != nil {
		patchGroupFailure(w, err)
		return
	}
	response := map[string]any{}
	if len(rows) > limit {
		rows = rows[:limit]
		response["next_cursor"] = base64.RawURLEncoding.EncodeToString([]byte(appID.String() + "/" + strconv.Itoa(rows[limit-1].ID)))
	}
	groups, err := h.groupResponse(r.Context(), appID, rows)
	if err != nil {
		patchGroupFailure(w, err)
		return
	}
	response["patch_groups"] = groups
	respondJSON(w, 200, response)
}

func (h *ReleaseHandler) GetPatchGroup(w http.ResponseWriter, r *http.Request) {
	appID, name, ok := h.groupAccess(w, r, false)
	if !ok {
		return
	}
	rows, err := h.DB.GetPatchGroups(r.Context(), appID, name, 0, 1)
	if err != nil {
		patchGroupFailure(w, err)
		return
	}
	h.respondPatchGroup(w, r, appID, rows)
}

func (h *ReleaseHandler) respondPatchGroup(w http.ResponseWriter, r *http.Request, appID uuid.UUID, rows []db.PatchGroupRow) {
	groups, err := h.groupResponse(r.Context(), appID, rows)
	if err != nil {
		patchGroupFailure(w, err)
		return
	}
	if len(groups) == 0 {
		patchGroupFailure(w, db.ErrPatchGroupNotFound)
		return
	}
	respondJSON(w, 200, map[string]any{"patch_group": groups[0]})
}

func (h *ReleaseHandler) AddPatchGroupReleases(w http.ResponseWriter, r *http.Request) {
	appID, name, ok := h.groupAccess(w, r, true)
	if !ok {
		return
	}
	var body struct {
		IDs      []int    `json:"release_ids"`
		Versions []string `json:"release_versions"`
	}
	if err := strictSelectionBody(r, &body); err != nil || len(body.IDs)+len(body.Versions) == 0 {
		respondCodedError(w, 400, "malformed_request_body", "Provide release IDs or versions")
		return
	}
	row, err := h.DB.AddPatchGroupReleases(r.Context(), appID, name, body.IDs, body.Versions)
	if err != nil {
		patchGroupFailure(w, err)
		return
	}
	h.respondPatchGroup(w, r, appID, []db.PatchGroupRow{row})
}

func (h *ReleaseHandler) RemovePatchGroupRelease(w http.ResponseWriter, r *http.Request) {
	appID, name, ok := h.groupAccess(w, r, true)
	if !ok {
		return
	}
	id, err := parseIntParam(r, "releaseId")
	if err != nil || id < 1 {
		respondCodedError(w, 400, "invalid_release_id", "Invalid release ID")
		return
	}
	if err := h.DB.RemovePatchGroupRelease(r.Context(), appID, name, id); err != nil {
		patchGroupFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *ReleaseHandler) PromotePatchGroup(w http.ResponseWriter, r *http.Request) {
	h.groupAction(w, r, "promote")
}
func (h *ReleaseHandler) SetPatchGroupRollout(w http.ResponseWriter, r *http.Request) {
	h.groupAction(w, r, "rollout")
}
func (h *ReleaseHandler) RollbackPatchGroup(w http.ResponseWriter, r *http.Request) {
	h.groupAction(w, r, "rollback")
}
func (h *ReleaseHandler) RollforwardPatchGroup(w http.ResponseWriter, r *http.Request) {
	h.groupAction(w, r, "rollforward")
}

func (h *ReleaseHandler) groupAction(w http.ResponseWriter, r *http.Request, action string) {
	appID, name, ok := h.groupAccess(w, r, true)
	if !ok {
		return
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, selection.MaxJSON+1))
	var req struct {
		Platforms  []string `json:"platforms"`
		Channel    *string  `json:"channel"`
		Percentage *float64 `json:"rollout_percentage"`
		Reason     *string  `json:"break_glass_reason"`
	}
	optional := action == "rollback" || action == "rollforward"
	if optional && len(raw) == 0 {
		raw = []byte("{}")
	}
	if err != nil || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || selection.StrictJSON(raw, &req) != nil ||
		(req.Platforms != nil && len(req.Platforms) == 0) || (action != "promote" && req.Channel != nil) ||
		(optional && req.Percentage != nil) || (action == "rollback" && req.Reason != nil) {
		respondCodedError(w, 400, "malformed_request_body", "Invalid patch group request")
		return
	}
	for _, platform := range req.Platforms {
		if !selection.Platform(platform) {
			respondCodedError(w, 400, "malformed_request_body", "Invalid platform")
			return
		}
	}
	op := db.PatchGroupAction{Action: action, Platforms: req.Platforms}
	if action == "promote" {
		if req.Channel == nil || strings.TrimSpace(*req.Channel) == "" {
			respondCodedError(w, 400, "missing_channel", "Provide a channel")
			return
		}
		if utf8.RuneCountInString(*req.Channel) > 128 || !selection.Text(*req.Channel, 512) {
			respondCodedError(w, 400, "invalid_channel_name", "Invalid channel name")
			return
		}
		op.Channel = *req.Channel
	}
	if req.Percentage != nil {
		op.BasisPoints, err = db.RolloutBasisPoints(*req.Percentage)
	}
	if err != nil || (action == "rollout" && req.Percentage == nil) {
		respondCodedError(w, 400, "invalid_rollout_percentage", "Use a percentage from 0.01 to 100 with at most two decimal places")
		return
	}
	op.Verified, err = h.verifyGroupUploads(r.Context(), appID, name, op.Platforms)
	if err != nil {
		patchGroupFailure(w, err)
		return
	}
	response, err := h.DB.ApplyPatchGroupAction(r.Context(), appID, name, op)
	if err != nil {
		patchGroupFailure(w, err)
		return
	}
	respondJSON(w, 200, response)
}

// Storage reads happen before the transaction. The locked database pass
// selects current members again and checks each artifact's identity.
func (h *ReleaseHandler) verifyGroupUploads(ctx context.Context, appID uuid.UUID, name string, platforms []string) (db.VerifiedPatchArtifacts, error) {
	groups, err := h.DB.GetPatchGroups(ctx, appID, name, 0, 1)
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return nil, db.ErrPatchGroupNotFound
	}
	verified := db.VerifiedPatchArtifacts{}
	for _, release := range groups[0].Releases {
		statuses, err := h.DB.GetReleasePlatformStatuses(ctx, release.ID)
		if err != nil {
			return nil, err
		}
		for platform, status := range statuses {
			if status != models.ReleaseStatusActive || (len(platforms) > 0 && !slices.Contains(platforms, platform)) {
				continue
			}
			if release.SelectionProtocol != 1 {
				return nil, db.ErrSelectionProtocol
			}
			if err := verifyPatchUploads(ctx, h.DB, h.Storage, release.ID, verified); err != nil {
				return nil, err
			}
			break
		}
	}
	return verified, nil
}
