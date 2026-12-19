package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
	"github.com/shorebird-server/internal/selection"
	"github.com/shorebird-server/internal/storage"
)

// parseUUID parses a UUID string.
func parseUUID(s string) (uuid.UUID, error) {
	return uuid.Parse(s)
}

// parseIntParam parses an integer URL parameter.
func parseIntParam(r *http.Request, name string) (int, error) {
	return strconv.Atoi(chi.URLParam(r, name))
}

// ReleaseHandler handles release-related API endpoints.
type ReleaseHandler struct {
	V3      *V3Config
	DB      db.Store
	Storage storage.Store
	BaseURL string
	Signing *SigningHandler
}

// GetReleases handles GET /api/v1/apps/{appId}/releases
func (h *ReleaseHandler) GetReleases(w http.ResponseWriter, r *http.Request) {
	appID, err := parseUUID(chi.URLParam(r, "appId"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, appID, false); !ok {
		return
	}

	sideloadable := r.URL.Query().Get("sideloadable") == "true"

	releases, err := h.DB.GetReleasesByAppID(r.Context(), appID, sideloadable)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to fetch releases", nil)
		return
	}

	names, err := h.DB.ReleaseGroupNames(r.Context(), appID)
	if err != nil {
		respondError(w, 500, "Failed to load patch groups", nil)
		return
	}
	result, err := h.releaseModels(r.Context(), releases, names)
	if err != nil {
		respondError(w, 500, "Failed to load release platforms", nil)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"releases": result})
}

func (h *ReleaseHandler) GetRelease(w http.ResponseWriter, r *http.Request) {
	id, ok := h.selectionAccess(w, r, false)
	if !ok {
		return
	}
	rel, err := h.DB.GetReleaseByID(r.Context(), id)
	if err != nil {
		respondError(w, 404, "Release not found", nil)
		return
	}
	names, err := h.DB.ReleaseGroupNames(r.Context(), rel.AppID)
	if err != nil {
		respondError(w, 500, "Failed to load patch groups", nil)
		return
	}
	result, err := h.releaseModels(r.Context(), []db.ReleaseRow{*rel}, names)
	if err != nil {
		respondError(w, 500, "Failed to load release platforms", nil)
		return
	}
	respondJSON(w, 200, map[string]any{"release": result[0]})
}

func (h *ReleaseHandler) releaseModels(ctx context.Context, releases []db.ReleaseRow, groups map[int][]string) ([]models.Release, error) {
	result := make([]models.Release, 0, len(releases))
	for _, rel := range releases {
		statuses, platforms, err := h.releasePlatformDetails(ctx, rel.ID)
		if err != nil {
			return nil, err
		}
		result = append(result, models.Release{
			SelectionProtocol: rel.SelectionProtocol,
			ID:                rel.ID,
			AppID:             rel.AppID,
			SupportsAssets:    rel.SelectionProtocol == 1 && supportsAssetPatching(rel.FlutterRevision),
			Version:           rel.Version,
			FlutterRevision:   rel.FlutterRevision,
			FlutterVersion:    rel.FlutterVersion,
			DisplayName:       rel.DisplayName,
			Notes:             rel.Notes,
			PlatformStatuses:  statuses,
			Platforms:         platforms,
			CreatedAt:         rel.CreatedAt.Time,
			UpdatedAt:         rel.UpdatedAt.Time,
			PatchGroups:       append([]string{}, groups[rel.ID]...),
		})
	}
	return result, nil
}

// CreateRelease handles POST /api/v1/apps/{appId}/releases
func (h *ReleaseHandler) CreateRelease(w http.ResponseWriter, r *http.Request) {
	appID, err := parseUUID(chi.URLParam(r, "appId"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, appID, true); !ok {
		return
	}

	var req models.CreateReleaseRequest
	if err := decodeReleaseCreate(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request body", nil)
		return
	}

	protocol := 1
	if req.SelectionProtocol != nil {
		protocol = *req.SelectionProtocol
	}
	if protocol != 1 && protocol != 2 && protocol != 3 {
		respondCodedError(w, 400, "invalid_selection_protocol", "selection_protocol must be 1, 2 or 3")
		return
	}
	if protocol == 3 && (h.V3 == nil || h.V3.Apps[appID.String()].Root == "") {
		respondCodedError(w, 403, "trust_unverified", "trust_unverified")
		return
	}
	if !selection.Text(req.Version, 256) {
		respondError(w, 400, "Invalid release version", nil)
		return
	}
	slices.Sort(req.PatchGroups)
	req.PatchGroups = slices.Compact(req.PatchGroups)
	release, err := h.DB.CreateGroupedRelease(r.Context(), db.ReleaseRow{
		AppID: appID, Version: req.Version, FlutterRevision: req.FlutterRevision, FlutterVersion: req.FlutterVersion,
		DisplayName: req.DisplayName, SelectionProtocol: protocol,
	}, req.PatchGroups)
	if err != nil {
		if errors.Is(err, db.ErrReleaseReserved) {
			respondCodedError(w, 409, "release_namespace_reserved", err.Error())
			return
		}
		patchGroupFailure(w, err)
		return
	}

	respondJSON(w, http.StatusCreated, models.CreateReleaseResponse{
		Release: models.Release{
			SelectionProtocol: release.SelectionProtocol,
			SupportsAssets:    release.SelectionProtocol == 1 && supportsAssetPatching(release.FlutterRevision),
			PatchGroups:       append([]string{}, req.PatchGroups...),
			ID:                release.ID,
			AppID:             release.AppID,
			Version:           release.Version,
			FlutterRevision:   release.FlutterRevision,
			FlutterVersion:    release.FlutterVersion,
			DisplayName:       release.DisplayName,
			Notes:             release.Notes,
			PlatformStatuses:  map[string]string{},
			Platforms:         map[string]models.ReleasePlatformDetails{},
			CreatedAt:         release.CreatedAt.Time,
			UpdatedAt:         release.UpdatedAt.Time,
		},
	})
}

// UpdateRelease handles PATCH /api/v1/apps/{appId}/releases/{releaseId}
func (h *ReleaseHandler) UpdateRelease(w http.ResponseWriter, r *http.Request) {
	appID, err := parseUUID(chi.URLParam(r, "appId"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, appID, true); !ok {
		return
	}
	releaseID, err := parseIntParam(r, "releaseId")
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid release ID", nil)
		return
	}
	if !h.releaseBelongsToApp(w, r, releaseID, appID) {
		return
	}

	var req models.UpdateReleaseRequest
	if immutable, err := readReleaseUpdate(r, &req); immutable {
		respondCodedError(w, 400, "immutable_release_identity", "Release identity is immutable")
		return
	} else if err != nil {
		respondError(w, 400, "Invalid request body", nil)
		return
	}
	if (req.Platform == "") != (req.Status == "") || (req.Platform != "" && (!selection.Platform(req.Platform) ||
		(req.Status != models.ReleaseStatusDraft && req.Status != models.ReleaseStatusActive && req.Status != models.ReleaseStatusInactive))) {
		respondCodedError(w, 400, "invalid_release_status", "Provide a valid platform and status together")
		return
	}
	err = h.DB.UpdateGroupedRelease(r.Context(), appID, releaseID, db.ReleaseUpdate{
		Notes: req.Notes, PatchGroups: req.PatchGroups, Platform: req.Platform, Status: req.Status, Metadata: req.Metadata,
		PublishSelection: func(s *selection.State, c *db.SelectionCatalog) error {
			if err := publishSelection(s, c, req.Platform, req.Status, req.SelectionArches); err != nil {
				return err
			}
			if req.Metadata != nil {
				encoded, _ := json.Marshal(req.Metadata)
				c.StatusMetadata[req.Platform] = string(encoded)
			}
			return nil
		},
	})
	if err != nil {
		patchGroupFailure(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *ReleaseHandler) DeleteRelease(w http.ResponseWriter, r *http.Request) {
	appID, err := parseUUID(chi.URLParam(r, "appId"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, appID, true); !ok {
		return
	}
	releaseID, err := parseIntParam(r, "releaseId")
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid release ID", nil)
		return
	}
	if !h.releaseBelongsToApp(w, r, releaseID, appID) {
		return
	}
	err = h.DB.DeleteRelease(r.Context(), releaseID)
	if serviceAccessDenied(w, err) {
		return
	}
	// Another request may have deleted the release before the service app lock.
	if err != nil && !db.NoRow(err) {
		respondError(w, http.StatusInternalServerError, "Failed to delete release", strPtr(err.Error()))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// CreateReleaseArtifact handles POST /api/v1/apps/{appId}/releases/{releaseId}/artifacts
func (h *ReleaseHandler) CreateReleaseArtifact(w http.ResponseWriter, r *http.Request) {
	appID := chi.URLParam(r, "appId")
	parsedAppID, err := parseUUID(appID)
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	if _, ok := requireAppAccess(w, r, h.DB, parsedAppID, true); !ok {
		return
	}
	releaseID, err := parseIntParam(r, "releaseId")
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid release ID", nil)
		return
	}
	if !h.releaseBelongsToApp(w, r, releaseID, parsedAppID) {
		return
	}

	// The CLI sends multipart form data. Parse it.
	if err := r.ParseMultipartForm(100 << 20); err != nil { // 100MB max
		respondError(w, http.StatusBadRequest, "Failed to parse multipart form", nil)
		return
	}

	arch := r.FormValue("arch")
	platform := r.FormValue("platform")
	hash := r.FormValue("hash")
	sizeStr := r.FormValue("size")
	canSideloadStr := r.FormValue("can_sideload")
	filename := r.FormValue("filename")
	podfileLockHash := r.FormValue("podfile_lock_hash")

	// Get the release to know its version
	release, err := h.DB.GetReleaseByID(r.Context(), releaseID)
	if err != nil {
		respondError(w, http.StatusNotFound, "Release not found", nil)
		return
	}

	if release.SelectionProtocol == 3 && r.FormValue("signing") != "" {
		respondCodedError(w, 400, "malformed", "malformed")
		return
	}
	signing, ok := h.Signing.parseReleaseSigning(w, r, parsedAppID)
	if !ok {
		return
	}

	size, err := strconv.ParseInt(sizeStr, 10, 64)
	if err != nil || size <= 0 || size > maxStorageUploadBytes {
		respondError(w, http.StatusBadRequest, "Invalid artifact size", nil)
		return
	}
	canSideload := canSideloadStr == "true"

	// Generate a storage key
	storageKey := storage.GenerateReleaseStorageKey(appID, release.Version, platform, arch, filename)

	if release.SelectionProtocol == 3 {
		for k := range r.MultipartForm.Value {
			switch k {
			case "platform", "arch", "hash", "size", "filename", "podfile_lock_hash", "can_sideload":
			default:
				respondCodedError(w, 400, "malformed", "malformed")
				return
			}
		}
		if !selection.Platform(platform) || len(hash) != 64 || !allHex(hash) || len(arch) == 0 || len(arch) > 128 {
			respondCodedError(w, 400, "malformed", "malformed")
			return
		}
		storageKey = "staging-v3/packages/" + uuid.NewString()
	}
	// Create the artifact record in DB
	var phl *string
	if podfileLockHash != "" {
		phl = &podfileLockHash
	}

	artifact, err := h.DB.CreateReleaseArtifact(r.Context(), releaseID, arch, platform, hash, storageKey, size, canSideload, phl, signing)
	if serviceAccessDenied(w, err) {
		return
	}
	if err != nil {
		if errors.Is(err, db.ErrAppArchived) {
			respondCodedError(w, http.StatusForbidden, "app_archived", "App is archived")
			return
		}
		if errors.Is(err, db.ErrSelectionImmutable) {
			respondCodedError(w, 409, "selection_scope_immutable", err.Error())
			return
		}
		if errors.Is(err, db.ErrSigningPolicyConflict) {
			respondError(w, http.StatusConflict, "Release signing policy is immutable", nil)
			return
		}
		respondError(w, http.StatusInternalServerError, "Failed to create artifact record", strPtr(err.Error()))
		return
	}

	// Generate presigned upload URL
	uploadURL, err := h.Storage.GeneratePresignedUploadURL(r.Context(), storageKey, false, 30*time.Minute, size)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to generate upload URL", strPtr(err.Error()))
		return
	}

	respondJSON(w, http.StatusCreated, models.CreateReleaseArtifactResponse{
		ID:              artifact.ID,
		ReleaseID:       artifact.ReleaseID,
		Arch:            artifact.Arch,
		Platform:        artifact.Platform,
		Hash:            artifact.Hash,
		Size:            artifact.Size,
		URL:             uploadURL,
		CreatedAt:       artifact.CreatedAt.Time,
		CanSideload:     artifact.CanSideload,
		PodfileLockHash: artifact.PodfileLockHash,
	})
}

// GetReleaseArtifacts handles GET /api/v1/apps/{appId}/releases/{releaseId}/artifacts
func (h *ReleaseHandler) GetReleaseArtifacts(w http.ResponseWriter, r *http.Request) {
	appID, err := parseUUID(chi.URLParam(r, "appId"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid app ID", nil)
		return
	}
	app, ok := requireAppAccess(w, r, h.DB, appID, false)
	if !ok {
		return
	}
	releaseID, err := parseIntParam(r, "releaseId")
	if err != nil {
		respondError(w, http.StatusBadRequest, "Invalid release ID", nil)
		return
	}
	release, err := h.DB.GetReleaseByID(r.Context(), releaseID)
	if err != nil || release.AppID != appID {
		respondError(w, http.StatusNotFound, "Release not found for this app", nil)
		return
	}

	var archPtr, platformPtr *string
	if a := r.URL.Query().Get("arch"); a != "" {
		archPtr = &a
	}
	if p := r.URL.Query().Get("platform"); p != "" {
		platformPtr = &p
	}

	artifacts, err := h.DB.GetReleaseArtifacts(r.Context(), releaseID, archPtr, platformPtr)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Failed to fetch artifacts", nil)
		return
	}

	if release.SelectionProtocol == 3 {
		manage := canAccessOrganization(r, h.DB, app.OrganizationID, true)
		artifacts, err = readableV3Packages(r.Context(), h.DB, release, artifacts, manage)
		if err != nil {
			v3Error(w, err)
			return
		}
	}
	var result []models.ReleaseArtifact
	for _, a := range artifacts {
		signing, err := h.Signing.artifactSigning(r.Context(), appID, a)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "Failed to load release signing policy", nil)
			return
		}
		// Storage owns URL generation: local reads are signed and S3 reads use its private bucket.
		downloadURL, err := h.Storage.GeneratePresignedDownloadURL(r.Context(), a.StorageKey, false, 30*time.Minute)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "Failed to generate artifact download URL", nil)
			return
		}
		result = append(result, models.ReleaseArtifact{
			ID:              a.ID,
			ReleaseID:       a.ReleaseID,
			Arch:            a.Arch,
			Platform:        a.Platform,
			Hash:            a.Hash,
			Size:            a.Size,
			URL:             downloadURL,
			CanSideload:     a.CanSideload,
			PodfileLockHash: a.PodfileLockHash,
			CreatedAt:       a.CreatedAt.Time,
			Signing:         signing,
		})
	}

	if result == nil {
		result = []models.ReleaseArtifact{}
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{"artifacts": result})
}

// Package readers use the immutable artifact IDs recorded by admission. A
// publisher also needs its pending bytes to measure a draft platform.
func readableV3Packages(ctx context.Context, store db.Store, release *db.ReleaseRow, artifacts []db.ArtifactRow, manage bool) ([]db.ArtifactRow, error) {
	var result []db.ArtifactRow
	err := store.AuthorityTransaction(ctx, release.ID, func(tx *db.AuthorityTx) error {
		result = nil
		if tx.Release.AppID != release.AppID {
			return db.ErrSelectionProtocol
		}
		admitted := map[string]string{}
		rows, err := tx.Rows(`SELECT platform,document FROM v3_targets WHERE release_id=$1`, release.ID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var platform, raw string
			if err := rows.Scan(&platform, &raw); err != nil {
				rows.Close()
				return err
			}
			var proof struct {
				Primary    string `json:"release_artifact_id"`
				Supplement string `json:"supplement_artifact_id"`
			}
			if err := json.Unmarshal([]byte(raw), &proof); err != nil {
				rows.Close()
				return err
			}
			admitted[proof.Primary] = platform
			if proof.Supplement != "" {
				admitted[proof.Supplement] = platform
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, a := range artifacts {
			var key, hash, platform, status string
			var ever bool
			var size int64
			err := tx.Row(`SELECT a.storage_key,a.hash,a.platform,a.size,COALESCE(p.status,'draft'),COALESCE(v.ever_active,FALSE)
				FROM release_artifacts a LEFT JOIN release_platform_statuses p ON p.release_id=a.release_id AND p.platform=a.platform
				LEFT JOIN v3_platforms v ON v.release_id=a.release_id AND v.platform=a.platform
				WHERE a.release_id=$1 AND a.id=$2`, release.ID, a.ID).Scan(&key, &hash, &platform, &size, &status, &ever)
			if db.NoRow(err) {
				continue
			}
			if err != nil {
				return err
			}
			if hash != a.Hash || size != a.Size || platform != a.Platform {
				continue
			}
			switch {
			case admitted[strconv.Itoa(a.ID)] == platform && key == storage.ImmutableName("packages", hash):
			case manage && status == "draft" && !ever && strings.HasPrefix(key, "staging-v3/packages/"):
			default:
				continue
			}
			a.StorageKey = key
			result = append(result, a)
		}
		return nil
	})
	return result, err
}

func (h *ReleaseHandler) releaseBelongsToApp(w http.ResponseWriter, r *http.Request, releaseID int, appID uuid.UUID) bool {
	release, err := h.DB.GetReleaseByID(r.Context(), releaseID)
	if err != nil || release.AppID != appID {
		respondError(w, http.StatusNotFound, "Release not found for this app", nil)
		return false
	}
	return true
}

func (h *ReleaseHandler) releasePlatformDetails(ctx context.Context, releaseID int) (map[string]string, map[string]models.ReleasePlatformDetails, error) {
	statuses, err := h.DB.GetReleasePlatformStatuses(ctx, releaseID)
	if err != nil {
		return nil, nil, err
	}
	if statuses == nil {
		statuses = map[string]string{}
	}
	platforms := map[string]models.ReleasePlatformDetails{}
	for platform, status := range statuses {
		platforms[platform] = models.ReleasePlatformDetails{Status: status}
	}
	artifacts, err := h.DB.GetReleaseArtifacts(ctx, releaseID, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	policies := map[string]db.ArtifactRow{}
	for _, artifact := range artifacts {
		if previous, ok := policies[artifact.Platform]; ok && !sameSigningPolicy(previous, artifact) {
			return nil, nil, db.ErrSigningPolicyConflict
		}
		policies[artifact.Platform] = artifact
	}
	for platform, policy := range policies {
		details, ok := platforms[platform]
		if !ok {
			details.Status = models.ReleaseStatusDraft
		}
		details.SigningMode = policy.SigningMode
		platforms[platform] = details
	}
	return statuses, platforms, nil
}
