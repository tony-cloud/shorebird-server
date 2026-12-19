package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
)

const assetByteLimit int64 = 100 << 20

func supportsAssetPatching(revision string) bool {
	if revision == "" {
		return false
	}
	if mode := os.Getenv("PATCH_DELIVERY_ENCRYPTION"); mode != "" && mode != PatchDeliveryEncryptionOff {
		return false
	}
	for _, rev := range strings.Split(os.Getenv("SHOREBIRD_ASSET_FLUTTER_REVISIONS"), ",") {
		if strings.TrimSpace(rev) == revision {
			return true
		}
	}
	return false
}

type assetTarget struct {
	org      int
	release  *db.ReleaseRow
	patch    int
	platform string
}

func (h buildHandler) assetTarget(w http.ResponseWriter, r *http.Request, code string) (assetTarget, bool) {
	var t assetTarget
	app, ok := appAccessFromPath(w, r, h.db, true)
	if !ok {
		return t, false
	}
	id, err := strconv.Atoi(chi.URLParam(r, "patchId"))
	if err != nil || id < 1 {
		buildFailure(w, 400, code+"malformed_request_body")
		return t, false
	}
	p, err := h.db.GetPatchByID(r.Context(), id)
	if err != nil {
		buildFailure(w, 404, code+"patch_not_found")
		return t, false
	}
	release, err := h.db.GetReleaseByID(r.Context(), p.ReleaseID)
	if err != nil || release.AppID != app.ID {
		buildFailure(w, 404, code+"patch_not_found")
		return t, false
	}
	if strings.TrimSpace(os.Getenv("SHOREBIRD_ASSET_FLUTTER_REVISIONS")) == "" {
		buildFailure(w, 403, code+"not_enabled")
		return t, false
	}
	if release.SelectionProtocol != 1 || !supportsAssetPatching(release.FlutterRevision) {
		buildFailure(w, 409, code+"unsupported_flutter_revision")
		return t, false
	}
	artifacts, err := h.db.GetPatchArtifacts(r.Context(), id)
	if err != nil {
		buildFailure(w, 424, code+"error")
		return t, false
	}
	platform := p.Platform
	for _, a := range artifacts {
		if platform == "" {
			platform = a.Platform
		}
		if platform != a.Platform {
			buildFailure(w, 400, code+"platform_unknown")
			return t, false
		}
	}
	if len(artifacts) == 0 || !buildPlatform(platform) {
		buildFailure(w, 400, code+"platform_unknown")
		return t, false
	}
	return assetTarget{app.OrganizationID, release, id, platform}, true
}

func assetStoreError(w http.ResponseWriter, err error, code string) {
	if serviceAccessDenied(w, err) {
		return
	}
	switch {
	case errors.Is(err, db.ErrBuildFrozen):
		buildFailure(w, 409, code+"patch_under_approval")
	case errors.Is(err, db.ErrAppArchived):
		buildFailure(w, 403, "app_archived")
	case errors.Is(err, db.ErrBuildPlatform):
		buildFailure(w, 400, code+"platform_unknown")
	case errors.Is(err, db.ErrAssetConflict):
		buildFailure(w, 409, err.Error())
	case errors.Is(err, db.ErrAssetMissing), errors.Is(err, db.ErrAssetSize):
		buildFailure(w, 400, err.Error())
	default:
		buildFailure(w, 424, code+"error")
	}
}

type assetBlob struct {
	Hash string `json:"hash"`
	Size *int64 `json:"size"`
}

func (h buildHandler) assetUploads(w http.ResponseWriter, r *http.Request) {
	const code = "patch_asset_uploads_"
	t, ok := h.assetTarget(w, r, code)
	if !ok {
		return
	}
	var req struct {
		Blobs []assetBlob `json:"blobs"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	if decodePatchMutation(r, &req, false) != nil || len(req.Blobs) == 0 {
		buildFailure(w, 400, code+"malformed_request_body")
		return
	}
	seen := map[string]bool{}
	var total int64
	var pending []db.BuildUpload
	var grants []map[string]string
	for _, blob := range req.Blobs {
		if !buildDigest.MatchString(blob.Hash) || seen[blob.Hash] || blob.Size == nil || *blob.Size < 0 {
			buildFailure(w, 400, code+"malformed_request_body")
			return
		}
		seen[blob.Hash] = true
		if *blob.Size > assetByteLimit-total {
			buildFailure(w, 413, "patch_asset_limit_exceeded")
			return
		}
		total += *blob.Size
		u := db.BuildUpload{OrganizationID: t.org, Kind: "asset", AppID: t.release.AppID, ReleaseID: t.release.ID, PatchID: t.patch, Platform: t.platform, Size: *blob.Size, ExpectedHash: blob.Hash}
		grants = append(grants, map[string]string{"url": h.session(&u), "hash": blob.Hash, "upload_method": "resumable"})
		pending = append(pending, u)
	}
	if err := h.db.BuildAssets().OpenUploads(r.Context(), pending); err != nil {
		assetStoreError(w, err, code)
		return
	}
	respondJSON(w, 200, map[string]any{"uploads": grants})
}

type manifestEntry struct {
	assetBlob
	Encoding string `json:"encoding"`
}
type assetEntries map[string]manifestEntry

func validAssetName(name string) bool {
	switch name {
	case "AssetManifest.json", "AssetManifest.bin", "AssetManifest.bin.json", "FontManifest.json", "NOTICES.Z", "NativeAssetsManifest.json", "shorebird.yaml":
		return false
	}
	if strings.ContainsAny(name, "\\\x00") || strings.ContainsRune(name, '\uFFFD') {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (entries *assetEntries) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return errors.New("expected an asset map")
	}
	*entries = assetEntries{}
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok || !validAssetName(key) {
			return errors.New("invalid asset name")
		}
		if _, found := (*entries)[key]; found {
			return errors.New("duplicate asset name")
		}
		var entry manifestEntry
		if err = dec.Decode(&entry); err != nil {
			return err
		}
		if entry.Encoding != "whole" || entry.Size == nil || *entry.Size < 0 || !buildDigest.MatchString(entry.Hash) {
			return errors.New("invalid asset entry")
		}
		(*entries)[key] = entry
	}
	_, err := dec.Token()
	return err
}

// Match Dart String.compareTo (UTF-16 code units) and jsonEncode exactly.
// Asset keys cannot contain backslashes, so these JSON escapes are unambiguous.
func canonicalAssetManifest(entries assetEntries) string {
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b string) int { return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b))) })
	var out strings.Builder
	out.WriteString(`{"version":1,"assets":{`)
	for i, k := range keys {
		if i > 0 {
			out.WriteByte(',')
		}
		var escaped bytes.Buffer
		encoder := json.NewEncoder(&escaped)
		encoder.SetEscapeHTML(false)
		_ = encoder.Encode(k)
		key := strings.TrimSuffix(escaped.String(), "\n")
		key = strings.ReplaceAll(key, `\u2028`, "\u2028")
		key = strings.ReplaceAll(key, `\u2029`, "\u2029")
		entry := entries[k]
		fmt.Fprintf(&out, `%s:{"hash":"%s","size":%d,"encoding":"whole"}`, key, entry.Hash, *entry.Size)
	}
	out.WriteString("}}")
	return out.String()
}

func (h buildHandler) signAssets(w http.ResponseWriter, r *http.Request, t assetTarget, hash, provided string) (string, bool) {
	const code = "patch_asset_commit_"
	policy, err := h.signing.resolveReleaseSigningPolicy(r.Context(), t.release.ID, t.platform, "")
	if err != nil || policy.SigningMode == nil {
		buildFailure(w, 409, code+"signing_policy_missing")
		return "", false
	}
	switch *policy.SigningMode {
	case "managed":
		if provided != "" {
			buildFailure(w, 400, code+"signature_on_managed_release")
			return "", false
		}
		if len(h.signing.MasterKey) != 32 || policy.SigningKeyID == nil {
			buildFailure(w, 503, code+"signing_unavailable")
			return "", false
		}
		key, err := h.db.GetSigningKeyByID(r.Context(), *policy.SigningKeyID)
		if err != nil || key.AppID != t.release.AppID {
			buildFailure(w, 424, code+"signing_error")
			return "", false
		}
		signature, err := h.signing.signPatchHash(r.Context(), key, hash)
		if err != nil {
			buildFailure(w, 424, code+"signing_error")
			return "", false
		}
		return signature, true
	case "customer":
		if provided == "" {
			buildFailure(w, 400, "patch_signature_missing")
			return "", false
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(provided)
		if err != nil || len(sig) == 0 || base64.StdEncoding.EncodeToString(sig) != provided {
			buildFailure(w, 400, "patch_asset_manifest_invalid")
			return "", false
		}
		// Customer public keys are embedded in the release. The updater verifies the signature.
		return provided, true
	case "unsigned":
		if provided == "" {
			return "", true
		}
	}
	buildFailure(w, 400, "patch_asset_manifest_invalid")
	return "", false
}

func (h buildHandler) assetCommit(w http.ResponseWriter, r *http.Request) {
	const code = "patch_asset_commit_"
	t, ok := h.assetTarget(w, r, code)
	if !ok {
		return
	}
	var body struct {
		Assets    assetEntries `json:"assets"`
		Signature string       `json:"hash_signature"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	if decodePatchMutation(r, &body, false) != nil || len(body.Assets) == 0 {
		buildFailure(w, 400, "patch_asset_manifest_invalid")
		return
	}
	blobs := map[string]int64{}
	m := db.PatchAssetManifest{Platform: t.platform}
	for _, entry := range body.Assets {
		if size, seen := blobs[entry.Hash]; seen {
			if size != *entry.Size {
				buildFailure(w, 400, "patch_asset_blob_size_mismatch")
				return
			}
			continue
		}
		if *entry.Size > assetByteLimit-m.Size {
			buildFailure(w, 413, "patch_asset_limit_exceeded")
			return
		}
		blobs[entry.Hash] = *entry.Size
		m.Size += *entry.Size
	}
	m.Content = canonicalAssetManifest(body.Assets)
	m.Hash = sha256Hex([]byte(m.Content))
	m.Signature, ok = h.signAssets(w, r, t, m.Hash, body.Signature)
	if !ok {
		return
	}
	err := h.db.BuildAssets().CommitManifest(r.Context(), t.release.AppID, t.org, t.release.ID, t.patch, m, blobs, func(key, hash string, size int64) error {
		reader, err := h.store.GetObject(r.Context(), key, false)
		if err != nil {
			return db.ErrAssetMissing
		}
		defer reader.Close()
		digest := sha256.New()
		n, err := io.Copy(digest, io.LimitReader(reader, size+1))
		if err != nil {
			return db.ErrAssetMissing
		}
		if n != size {
			return db.ErrAssetSize
		}
		if hex.EncodeToString(digest.Sum(nil)) != hash {
			return db.ErrAssetMissing
		}
		return nil
	})
	if err != nil {
		assetStoreError(w, err, code)
		return
	}
	respondJSON(w, 200, m)
}

func (h *DeviceHandler) deviceAssets(r *http.Request, req models.PatchCheckRequest, app uuid.UUID, patch *db.PatchWithArtifactRow) (*models.PatchAssetManifest, bool, error) {
	m, err := h.DB.GetPatchAssetManifest(r.Context(), app, patch.ID)
	if err != nil || m == nil {
		return nil, err == nil, err
	}
	if !req.SupportsAssets || req.SelectionProtocol > 1 || req.Platform != m.Platform || !supportsAssetPatching(m.Revision) || h.PatchDelivery.EncryptionMode != "" && h.PatchDelivery.EncryptionMode != PatchDeliveryEncryptionOff {
		return nil, false, nil
	}
	expires := time.Now().Add(30 * time.Minute)
	if end := patch.OfflineExpiresAt.Ptr(); end != nil && expires.After(*end) {
		expires = *end
	}
	token, hash := buildToken()
	if err = h.DB.BuildAssets().GrantAssets(r.Context(), patch.ID, hash, expires.Unix()); err != nil {
		return nil, false, err
	}
	base := strings.TrimRight(h.BaseURL, "/") + "/api/v1/patch-assets/" + token + "/"
	result := &models.PatchAssetManifest{ManifestURL: base + "manifest.json", BlobBaseURL: base, Hash: m.Hash}
	if m.Signature != "" {
		result.HashSignature = &m.Signature
	}
	return result, true, nil
}

func (h buildHandler) downloadAsset(w http.ResponseWriter, r *http.Request) {
	grant, file := chi.URLParam(r, "grant"), chi.URLParam(r, "file")
	if len(grant) != 43 || file != "manifest.json" && !buildDigest.MatchString(file) {
		http.NotFound(w, r)
		return
	}
	f, err := h.db.BuildAssets().AssetFile(r.Context(), sha256Hex([]byte(grant)), file)
	if err != nil || !supportsAssetPatching(f.Revision) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if file == "manifest.json" {
		if sha256Hex([]byte(f.Content)) != f.Hash {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, f.Content)
		return
	}
	obj, err := h.store.GetObject(r.Context(), f.Key, false)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer obj.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(f.Size, 10))
	_, _ = io.CopyN(w, obj, f.Size)
}
