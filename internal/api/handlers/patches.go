package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
	"github.com/shorebird-server/internal/storage"
)

// PatchHandler handles patch-related API endpoints.
type PatchHandler struct {
	DB      db.Store
	Storage storage.Store
	Signing *SigningHandler
}

// CreatePatch handles POST /api/v1/apps/{appId}/patches
func (h *PatchHandler) CreatePatch(w http.ResponseWriter, r *http.Request) {
	appID := chi.URLParam(r, "appId")
	parsedAppID, err := uuid.Parse(appID)
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, parsedAppID, true); !ok {
		return
	}

	var req models.CreatePatchRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}

	// Validate release exists and belongs to this app
	release, err := h.DB.GetReleaseByID(r.Context(), req.ReleaseID)
	if err != nil {
		respondError(w, http.StatusNotFound, "Release not found", nil)
		return
	}
	if release.AppID.String() != appID {
		respondError(w, http.StatusNotFound, "Release not found for this app", nil)
		return
	}

	if release.SelectionProtocol == 3 {
		selectionFailure(w, conflict("selection_protocol_mismatch"))
		return
	}
	if req.Platform == "" {
		req.Platform, _ = req.Metadata["release_platform"].(string)
	}
	verified := db.VerifiedPatchArtifacts{}
	if release.SelectionProtocol == 1 && req.LinkKey != nil && req.Platform != "" {
		patches, e := h.DB.ListLifecyclePatches(r.Context(), release.ID)
		if e != nil {
			patchActionFailure(w, e)
			return
		}
		for _, p := range patches {
			if p.Platform != req.Platform || p.LinkKey == nil || *p.LinkKey != *req.LinkKey {
				continue
			}
			if p.Channel == "" && !p.IsRolledBack {
				if e = verifyPatchArtifacts(r.Context(), h.DB, h.Storage, p.ID, verified); e != nil {
					respondError(w, 503, "Failed to inspect patch upload", nil)
					return
				}
			}
			break
		}
	}
	patch, err := h.DB.AllocatePatch(r.Context(), parsedAppID, db.PatchAllocation{
		ReleaseID: req.ReleaseID, Platform: req.Platform, LinkKey: req.LinkKey, GitSHA: req.GitSHA, GitDirty: req.GitDirty, Verified: verified,
	})
	if err != nil {
		patchActionFailure(w, err)
		return
	}
	patch.SupportsAssets = release.SelectionProtocol == 1 && supportsAssetPatching(release.FlutterRevision)
	status := http.StatusCreated
	if !patch.Created {
		status = http.StatusOK
	}
	respondJSON(w, status, patch)
}

// CreatePatchArtifact handles POST /api/v1/apps/{appId}/patches/{patchId}/artifacts
func (h *PatchHandler) CreatePatchArtifact(w http.ResponseWriter, r *http.Request) {
	appID := chi.URLParam(r, "appId")
	parsedAppID, err := uuid.Parse(appID)
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, parsedAppID, true); !ok {
		return
	}
	patchID, err := strconv.Atoi(chi.URLParam(r, "patchId"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid patch ID", nil)
		return
	}

	// Parse multipart form
	if err := r.ParseMultipartForm(100 << 20); err != nil {
		respondError(w, http.StatusBadRequest, "Failed to parse multipart form", nil)
		return
	}

	arch := r.FormValue("arch")
	platform := r.FormValue("platform")
	hash := r.FormValue("hash")
	sizeStr := r.FormValue("size")
	hashSignature := r.FormValue("hash_signature")
	podfileLockHash := r.FormValue("podfile_lock_hash")
	offlineExpiresAtRaw := r.FormValue("offline_expires_at")

	size, err := strconv.ParseInt(sizeStr, 10, 64)
	if err != nil || size <= 0 || size > maxStorageUploadBytes {
		respondError(w, http.StatusBadRequest, "Invalid artifact size", nil)
		return
	}
	var offlineExpiresAt *time.Time
	if offlineExpiresAtRaw != "" {
		parsed, err := time.Parse(time.RFC3339, offlineExpiresAtRaw)
		if err != nil {
			respondError(w, http.StatusBadRequest, "Invalid offline_expires_at", strPtr(err.Error()))
			return
		}
		utc := parsed.UTC()
		offlineExpiresAt = &utc
	}

	// Get the patch to verify it exists and get release info
	patch, err := h.DB.GetPatchByID(r.Context(), patchID)
	if err != nil {
		respondError(w, http.StatusNotFound, "Patch not found", nil)
		return
	}

	release, err := h.DB.GetReleaseByID(r.Context(), patch.ReleaseID)
	if err != nil {
		respondError(w, http.StatusNotFound, "Release not found", nil)
		return
	}
	if release.AppID != parsedAppID {
		respondError(w, http.StatusNotFound, "Patch not found for this app", nil)
		return
	}

	if release.SelectionProtocol == 3 {
		selectionFailure(w, conflict("selection_protocol_mismatch"))
		return
	}
	if patch.Platform != "" && patch.Platform != platform {
		respondCodedError(w, http.StatusBadRequest, "patch_platform_mismatch", "Artifact platform does not match the patch")
		return
	}
	hash, hashSignature, ok := h.Signing.patchHashSignature(w, r, parsedAppID, release.ID, arch, platform, hash, hashSignature)
	if !ok {
		return
	}

	// Originals stay in the private bucket, including when encrypted delivery
	// publishes a separate ciphertext object in the patch bucket.
	filename := "dlc.vmcode"
	// A late upload from an abandoned attempt cannot overwrite a retry.
	if release.SelectionProtocol == 1 {
		filename = uuid.NewString() + "/" + filename
	}
	storageKey := storage.GeneratePatchStorageKey(appID, release.ID, patch.Number, platform, arch, filename)

	// Create the artifact record
	var hs *string
	if hashSignature != "" {
		hs = &hashSignature
	}
	var phl *string
	if podfileLockHash != "" {
		phl = &podfileLockHash
	}

	artifact, err := h.DB.CreatePatchArtifact(r.Context(), patchID, arch, platform, hash, storageKey, size, hs, phl, offlineExpiresAt)
	if serviceAccessDenied(w, err) {
		return
	}
	if errors.Is(err, db.ErrPatchImmutable) && release.SelectionProtocol == 1 {
		// An interrupted supplemental upload can resume the same registration.
		// The installed hash and its signing and expiry policy stay fixed.
		rows, e := h.DB.GetPatchArtifacts(r.Context(), patchID)
		if e != nil {
			patchActionFailure(w, e)
			return
		}
		for i := len(rows) - 1; i >= 0; i-- {
			a := rows[i]
			if a.Arch != arch || a.Platform != platform {
				continue
			}
			if a.Hash != hash || a.Size != size || !equalNullable(a.HashSignature, hs) || !equalNullable(a.PodfileLockHash, phl) || a.OfflineExpiresAt.Valid != (offlineExpiresAt != nil) || offlineExpiresAt != nil && !a.OfflineExpiresAt.Time.Equal(*offlineExpiresAt) {
				break
			}
			complete, e := storage.PatchObjectComplete(r.Context(), h.Storage, a.StorageKey, a.Size)
			if e != nil {
				respondError(w, 503, "Failed to inspect patch upload", nil)
				return
			}
			if !complete {
				artifact, storageKey, err = &a, a.StorageKey, nil
			}
			break
		}
	}
	if err != nil {
		if errors.Is(err, db.ErrAppArchived) {
			patchActionFailure(w, err)
			return
		}
		if errors.Is(err, db.ErrSelectionImmutable) {
			respondCodedError(w, 409, "immutable_artifact_storage_key", err.Error())
			return
		}
		if errors.Is(err, db.ErrPatchImmutable) {
			respondCodedError(w, 409, "patch_content_immutable", err.Error())
			return
		}
		respondError(w, http.StatusInternalServerError, "Failed to create artifact record", strPtr(err.Error()))
		return
	}

	uploadURL, err := h.Storage.GeneratePresignedUploadURL(r.Context(), storageKey, false, 30*time.Minute, size)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to generate upload URL", strPtr(err.Error()))
		return
	}

	var responseOfflineExpiresAt *time.Time
	if artifact.OfflineExpiresAt.Valid {
		responseOfflineExpiresAt = artifact.OfflineExpiresAt.Ptr()
	}
	respondJSON(w, http.StatusCreated, models.CreatePatchArtifactResponse{
		ID:               artifact.ID,
		PatchID:          artifact.PatchID,
		Arch:             artifact.Arch,
		Platform:         artifact.Platform,
		Hash:             artifact.Hash,
		Size:             artifact.Size,
		URL:              uploadURL,
		OfflineExpiresAt: responseOfflineExpiresAt,
	})
}

// GetPatches handles GET /api/v1/apps/{appId}/releases/{releaseId}/patches
func (h *PatchHandler) GetPatches(w http.ResponseWriter, r *http.Request) {
	appID, err := uuid.Parse(chi.URLParam(r, "appId"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, appID, false); !ok {
		return
	}
	releaseID, err := strconv.Atoi(chi.URLParam(r, "releaseId"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid release ID", nil)
		return
	}
	release, err := h.DB.GetReleaseByID(r.Context(), releaseID)
	if err != nil || release.AppID != appID {
		respondError(w, http.StatusNotFound, "Release not found for this app", nil)
		return
	}

	patches, err := h.DB.ListLifecyclePatches(r.Context(), releaseID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to fetch patches", nil)
		return
	}

	result := []map[string]any{}
	for _, p := range patches {
		artifacts, err := h.DB.GetPatchArtifacts(r.Context(), p.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "Failed to fetch patch artifacts", nil)
			return
		}
		artifactJSON := []map[string]interface{}{}
		latest := map[[2]string]int{}
		for _, a := range artifacts {
			latest[[2]string{a.Platform, a.Arch}] = a.ID
		}
		for _, a := range artifacts {
			if release.SelectionProtocol == 1 {
				if latest[[2]string{a.Platform, a.Arch}] != a.ID {
					continue
				}
				complete, e := storage.PatchObjectComplete(r.Context(), h.Storage, a.StorageKey, a.Size)
				if e != nil {
					respondError(w, 503, "Failed to inspect patch upload", nil)
					return
				}
				if !complete {
					continue
				}
			}
			artifactJSON = append(artifactJSON, map[string]interface{}{
				"id": a.ID, "patch_id": a.PatchID, "arch": a.Arch, "platform": a.Platform, "hash": a.Hash, "size": a.Size, "created_at": a.CreatedAt.Time,
			})
		}
		row := map[string]any{
			"id": p.ID, "release_id": p.ReleaseID, "patch_id": p.ID, "patch_number": p.Number,
			"number": p.Number, "artifacts": artifactJSON, "is_rolled_back": p.IsRolledBack,
			"notes": p.Notes, "created_at": p.CreatedAt.Time,
		}
		if p.Channel != "" || release.SelectionProtocol == 3 {
			row["channel"] = p.Channel
		}
		if p.Platform != "" {
			row["platform"] = p.Platform
		}
		if p.LinkKey != nil {
			row["link_key"] = p.LinkKey
		}
		if p.GitSHA != nil {
			row["git_sha"] = p.GitSHA
		}
		if p.GitDirty != nil {
			row["git_dirty"] = p.GitDirty
		}
		if p.PatchRollout != nil {
			row["rollout_percentage"] = p.Percentage
			row["rollout_timezone"] = p.Timezone
			row["rollout_pause_weekends"] = p.PauseWeekends
			if p.Steps != nil {
				row["rollout_steps"] = p.Steps
				row["rollout_next_step_at"] = p.NextStepAt
			}
		}
		result = append(result, row)
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{"patches": result})
}

func patchActionFailure(w http.ResponseWriter, err error) {
	if serviceAccessDenied(w, err) {
		return
	}
	if errors.Is(err, db.ErrAppArchived) {
		respondCodedError(w, http.StatusForbidden, "app_archived", "App is archived")
		return
	}
	if errors.Is(err, db.ErrSelectionProtocol) {
		selectionFailure(w, conflict("selection_protocol_mismatch"))
		return
	}
	if db.NoRow(err) {
		respondCodedError(w, 404, "patch_not_found", "Patch not found")
		return
	}
	code := db.PatchActionCode(err)
	status := http.StatusConflict
	switch code {
	case "invalid_patch_metadata", "patch_rollout_malformed_request_body", "patch_platform_not_found", "patch_platform_mismatch":
		status = http.StatusBadRequest
	case "patch_not_found", "channel_not_found":
		status = http.StatusNotFound
	case "":
		respondError(w, http.StatusInternalServerError, "Failed to update patch", nil)
		return
	}
	respondCodedError(w, status, code, code)
}

func (h *PatchHandler) PromotePatch(w http.ResponseWriter, r *http.Request) {
	h.changePatch(w, r, "promote")
}
func (h *PatchHandler) SetPatchRollout(w http.ResponseWriter, r *http.Request) {
	h.changePatch(w, r, "rollout")
}
func (h *PatchHandler) UpdatePatch(w http.ResponseWriter, r *http.Request) {
	h.changePatch(w, r, "notes")
}
func (h *PatchHandler) RollbackPatch(w http.ResponseWriter, r *http.Request) {
	h.changePatch(w, r, "rollback")
}
func (h *PatchHandler) RollforwardPatch(w http.ResponseWriter, r *http.Request) {
	h.changePatch(w, r, "rollforward")
}

func (h *PatchHandler) changePatch(w http.ResponseWriter, r *http.Request, action string) {
	appID, err := uuid.Parse(chi.URLParam(r, "appId"))
	if err != nil {
		respondError(w, 400, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, appID, true); !ok {
		return
	}
	change := db.PatchChange{Action: action}
	if id := chi.URLParam(r, "releaseId"); id != "" {
		if change.ReleaseID, err = strconv.Atoi(id); err != nil || change.ReleaseID <= 0 {
			respondError(w, 400, "Invalid release ID", nil)
			return
		}
	}
	if id := chi.URLParam(r, "patchId"); id != "" {
		if change.PatchID, err = strconv.Atoi(id); err != nil || change.PatchID <= 0 {
			respondError(w, 400, "Invalid patch ID", nil)
			return
		}
	}
	switch action {
	case "promote":
		var req struct {
			models.PromotePatchRequest
			db.RolloutRequest
		}
		err = decodePatchMutation(r, &req, false)
		if err == nil && (req.ChannelID <= 0 || req.PatchID <= 0) {
			respondError(w, 400, "Invalid patch or channel ID", nil)
			return
		}
		change.PatchID = req.PatchID
		change.ChannelID = req.ChannelID
		change.RolloutRequest = req.RolloutRequest
	case "notes":
		var req models.UpdatePatchRequest
		err = decodePatchMutation(r, &req, false)
		change.Notes = req.Notes
	default:
		err = decodePatchMutation(r, &change.RolloutRequest, action != "rollout")
	}
	if err != nil {
		respondCodedError(w, 400, "patch_rollout_malformed_request_body", "Invalid patch request")
		return
	}
	if action == "promote" || action == "rollout" || action == "rollforward" {
		patch, e := h.DB.GetPatchByID(r.Context(), change.PatchID)
		if e != nil || change.ReleaseID != 0 && patch.ReleaseID != change.ReleaseID {
			respondError(w, 404, "Patch not found for this release", nil)
			return
		}
		release, e := h.DB.GetReleaseByID(r.Context(), patch.ReleaseID)
		if e != nil || release.AppID != appID {
			respondError(w, 404, "Patch not found for this app", nil)
			return
		}
		if release.SelectionProtocol == 1 {
			change.Verified = db.VerifiedPatchArtifacts{}
			siblings, e := h.DB.ListLifecyclePatches(r.Context(), release.ID)
			if e != nil {
				patchActionFailure(w, e)
				return
			}
			for _, sibling := range siblings {
				if sibling.Number != patch.Number {
					continue
				}
				if e = verifyPatchArtifacts(r.Context(), h.DB, h.Storage, sibling.ID, change.Verified); e != nil {
					respondError(w, 503, "Failed to inspect patch upload", nil)
					return
				}
			}
		}
	}
	changed, err := h.DB.ChangePatch(r.Context(), appID, change)
	if err != nil {
		patchActionFailure(w, err)
		return
	}
	if !changed {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if action == "notes" && change.ReleaseID == 0 {
		respondJSON(w, 200, map[string]string{"status": "ok"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodePatchMutation(r *http.Request, target any, optional bool) error {
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&target); err != nil {
		if optional && errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if target == nil || d.Decode(new(any)) != io.EOF {
		return errors.New("unexpected data after patch request")
	}
	return nil
}
