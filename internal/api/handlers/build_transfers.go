package handlers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/storage"
)

type buildHandler struct {
	db      db.Store
	store   storage.Store
	signing *SigningHandler
	base    string
}

func registerBuildAssetsRoutes(r chi.Router, database db.Store, store storage.Store, signing *SigningHandler, baseURL string) {
	h := buildHandler{database, store, signing, strings.TrimRight(baseURL, "/")}
	const app = "/apps/{appId}"
	active := r.With(requireActiveApp(database))
	active.Post(app+"/runs", h.createRun)
	active.Patch(app+"/runs/{buildRunId}", h.linkRun)
	r.Get(app+"/runs", h.history)
	active.Post(app+"/releases/{releaseId}/symbols", h.symbols)
	active.Post(app+"/patches/{patchId}/symbols", h.symbols)
	active.Post(app+"/patches/{patchId}/assets/uploads", h.assetUploads)
	active.Post(app+"/patches/{patchId}/assets/commit", h.assetCommit)
}

func registerBuildTransfers(r chi.Router, database db.Store, store storage.Store) {
	h := buildHandler{db: database, store: store}
	r.Put("/build-transfers", h.transfer)
	r.Get("/patch-assets/{grant}/{file}", h.downloadAsset)
}

func buildToken() (token, digest string) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		panic(err)
	}
	token = base64.RawURLEncoding.EncodeToString(nonce[:])
	return token, sha256Hex([]byte(token))
}
func (h buildHandler) session(u *db.BuildUpload) string {
	token, digest := buildToken()
	u.TokenHash = digest
	return h.base + "/api/v1/build-transfers?token=" + token
}

var buildRange = regexp.MustCompile(`^bytes (?:([0-9]+)-([0-9]+)|\*)/([0-9]+)$`)

func parseBuildChunk(r *http.Request) (db.BuildChunk, error) {
	var chunk db.BuildChunk
	match := buildRange.FindStringSubmatch(r.Header.Get("Content-Range"))
	if match == nil || len(r.Header.Values("Content-Range")) != 1 {
		return chunk, db.ErrBuildRange
	}
	total, err := strconv.ParseInt(match[3], 10, 64)
	if err != nil || total > 1<<30 {
		return chunk, db.ErrBuildRange
	}
	chunk.Total = total
	chunk.Query = match[1] == ""
	var size int64
	if !chunk.Query {
		start, e1 := strconv.ParseInt(match[1], 10, 64)
		end, e2 := strconv.ParseInt(match[2], 10, 64)
		if e1 != nil || e2 != nil || end < start || end >= total {
			return chunk, db.ErrBuildRange
		}
		chunk.Start = start
		size = end - start + 1
	}
	// CLI chunks are 8 MiB. Bound each request independently of the session cap.
	if size > 8<<20 || r.ContentLength >= 0 && r.ContentLength != size {
		return chunk, db.ErrBuildRange
	}
	chunk.Body, err = io.ReadAll(io.LimitReader(r.Body, size+1))
	if err != nil || int64(len(chunk.Body)) != size {
		return chunk, db.ErrBuildRange
	}
	return chunk, nil
}

func (h buildHandler) transfer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := r.URL.Query().Get("token")
	if len(token) != 43 {
		http.NotFound(w, r)
		return
	}
	chunk, err := parseBuildChunk(r)
	if err != nil {
		respondError(w, 400, "Invalid upload range or length", nil)
		return
	}
	chunk.TokenHash = sha256Hex([]byte(token))
	var pending string
	var id int64
	progress, err := h.db.BuildAssets().Append(r.Context(), chunk, func(u db.BuildUpload, stream io.Reader) (string, string, error) {
		// Single-use object paths isolate retries and prevent overwriting a published blob.
		key := fmt.Sprintf("builds/%s/%s/%s", u.AppID, u.Kind, uuid.NewString())
		mime := "application/octet-stream"
		if u.Compression != "" {
			key += ".sbsymbols." + u.Compression
			mime = "application/" + u.Compression
		}
		pending, id = key, u.ID
		hash := sha256.New()
		if err := h.store.UploadObject(r.Context(), key, io.TeeReader(stream, hash), u.Size, mime, false); err != nil {
			return "", "", err
		}
		return key, hex.EncodeToString(hash.Sum(nil)), nil
	})
	if err == nil && progress.ReplacedKey != "" {
		if cleaner, ok := h.store.(storage.BuildCleanup); ok {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
			defer cancel()
			_ = cleaner.RemoveFailedBuild(ctx, progress.ReplacedKey)
		}
	}
	if err != nil && pending != "" {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
		defer cancel()
		if unused, checkErr := h.db.BuildAssets().Unpublished(ctx, id, pending); checkErr == nil && unused {
			if cleaner, ok := h.store.(storage.BuildCleanup); ok {
				_ = cleaner.RemoveFailedBuild(ctx, pending)
			}
		}
	}
	switch {
	case errors.Is(err, db.ErrBuildClosed):
		http.NotFound(w, r)
	case errors.Is(err, db.ErrBuildRange), errors.Is(err, db.ErrBuildDigest):
		respondError(w, 400, "Upload does not match the declared range or SHA-256 digest", nil)
	case err != nil:
		respondError(w, 503, "Could not persist the upload", nil)
	case progress.Complete:
		w.WriteHeader(http.StatusOK)
	default:
		if progress.Received > 0 {
			w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", progress.Received-1))
		}
		w.WriteHeader(http.StatusPermanentRedirect)
	}
}

func buildPlatform(p string) bool {
	switch p {
	case "ios", "android", "macos", "linux", "windows":
		return true
	}
	return false
}

func buildFailure(w http.ResponseWriter, status int, code string) {
	respondCodedError(w, status, code, strings.ReplaceAll(code, "_", " "))
}

var symbolArch = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func (h buildHandler) symbols(w http.ResponseWriter, r *http.Request) {
	app, ok := appAccessFromPath(w, r, h.db, true)
	if !ok {
		return
	}
	kind := "release"
	if chi.URLParam(r, "patchId") != "" {
		kind = "patch"
	}
	code := kind + "_symbols_create_"
	if !app.CrashReportingEnabled {
		buildFailure(w, 403, code+"crash_reporting_disabled")
		return
	}
	var body struct {
		Platform    string `json:"platform"`
		Arch        string `json:"arch"`
		Format      string `json:"format"`
		Compression string `json:"compression"`
		Size        *int64 `json:"size"`
	}
	id, err := strconv.Atoi(chi.URLParam(r, kind+"Id"))
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err != nil || id <= 0 || decodePatchMutation(r, &body, false) != nil || body.Size == nil || *body.Size <= 0 || !buildPlatform(body.Platform) || !symbolArch.MatchString(body.Arch) || body.Format != "sbsymbols" || body.Compression != "gzip" && body.Compression != "zstd" {
		buildFailure(w, 400, code+"malformed_request_body")
		return
	}
	if *body.Size > 100<<20 {
		buildFailure(w, 413, code+"too_large")
		return
	}
	u := db.BuildUpload{OrganizationID: app.OrganizationID, AppID: app.ID, Kind: kind, Platform: body.Platform, Arch: body.Arch, Compression: body.Compression, Size: *body.Size, ReleaseID: id}
	var patch *db.PatchRow
	if kind == "patch" {
		patch, err = h.db.GetPatchByID(r.Context(), id)
		if err != nil {
			buildFailure(w, 404, code+"patch_not_found")
			return
		}
		u.PatchID = id
		u.ReleaseID = patch.ReleaseID
	}
	release, err := h.db.GetReleaseByID(r.Context(), u.ReleaseID)
	if err != nil || release.AppID != app.ID {
		buildFailure(w, 404, code+kind+"_not_found")
		return
	}
	if patch != nil {
		artifacts, err := h.db.GetPatchArtifacts(r.Context(), id)
		if err != nil {
			buildFailure(w, 424, code+"error")
			return
		}
		mismatch := patch.Platform != "" && patch.Platform != body.Platform
		for _, a := range artifacts {
			mismatch = mismatch || a.Platform != body.Platform
		}
		if mismatch {
			buildFailure(w, 409, code+"platform_mismatch")
			return
		}
	}
	url := h.session(&u)
	if err = h.db.BuildAssets().OpenUploads(r.Context(), []db.BuildUpload{u}); err != nil {
		if serviceAccessDenied(w, err) {
			return
		}
		buildFailure(w, 424, code+"error")
		return
	}
	respondJSON(w, 200, map[string]string{"url": url, "upload_method": "resumable"})
}
