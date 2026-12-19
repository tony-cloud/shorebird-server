package handlers

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/storage"
)

type CrashHandler struct {
	DB      db.Store
	Storage storage.Store
}

func (h *CrashHandler) access(w http.ResponseWriter, r *http.Request, write bool) (*db.AppRow, bool) {
	app, ok := appAccessFromPath(w, r, h.DB, write)
	if !ok {
		return nil, false
	}
	if !app.CrashReportingEnabled {
		respondCodedError(w, 403, "crash_reporting_disabled", "Crash reporting is disabled for this app")
		return nil, false
	}
	if write && app.ArchivedAt.Valid {
		respondCodedError(w, 403, "app_archived", "App is archived")
		return nil, false
	}
	return app, true
}

func decodeCrashBody(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	err := d.Decode(v)
	if err == nil {
		err = d.Decode(new(any))
		if errors.Is(err, io.EOF) {
			return true
		}
	}
	var size *http.MaxBytesError
	if errors.As(err, &size) {
		respondError(w, 413, "Crash request exceeds 64 KiB", nil)
	} else {
		respondError(w, 400, "Invalid crash request", nil)
	}
	return false
}

func (h *CrashHandler) Settings(w http.ResponseWriter, r *http.Request) {
	app, ok := appAccessFromPath(w, r, h.DB, true)
	if !ok {
		return
	}
	var req struct {
		Enabled *bool `json:"crash_reporting_enabled"`
	}
	if !decodeCrashBody(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		respondError(w, 400, "crash_reporting_enabled must be a boolean", nil)
		return
	}
	if *req.Enabled && app.ArchivedAt.Valid {
		respondCodedError(w, 403, "app_archived", "App is archived")
		return
	}
	err := h.DB.SetCrashReporting(r.Context(), app.ID, app.OrganizationID, *req.Enabled)
	if db.NoRow(err) {
		respondError(w, 404, "App not found", nil)
		return
	}
	if err != nil {
		respondError(w, 500, "Failed to update crash reporting", nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type crashRequest struct {
	ReleaseID        int    `json:"release_id"`
	Platform         string `json:"platform"`
	PatchNumber      *int   `json:"patch_number"`
	Arch             string `json:"arch"`
	ExceptionClassID *int32 `json:"exception_class_id"`
	Signal           *int32 `json:"signal"`
	RawFrames        []struct {
		ImageKind string  `json:"image_kind"`
		PCOffset  *uint32 `json:"pc_offset"`
	} `json:"raw_frames"`
	OccurredAt time.Time `json:"occurred_at"`
}

var crashArch = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func crashPlatform(p string) bool {
	switch p {
	case "android", "ios", "linux", "macos", "windows":
		return true
	}
	return false
}

func (req crashRequest) record() (db.CrashRecord, bool) {
	var c db.CrashRecord
	if req.ReleaseID < 1 || req.ReleaseID > math.MaxInt32 || req.PatchNumber == nil || *req.PatchNumber < 0 || *req.PatchNumber > math.MaxInt32 ||
		!crashPlatform(req.Platform) || !crashArch.MatchString(req.Arch) ||
		req.OccurredAt.Unix() < 0 || req.OccurredAt.After(time.Now().Add(24*time.Hour)) ||
		len(req.RawFrames) < 1 || len(req.RawFrames) > 256 ||
		(req.ExceptionClassID != nil && *req.ExceptionClassID < 0) || (req.Signal != nil && (*req.Signal < 1 || *req.Signal > 127)) {
		return c, false
	}
	c = db.CrashRecord{
		ReleaseID: req.ReleaseID, Platform: req.Platform, PatchNumber: *req.PatchNumber,
		Arch: req.Arch, ExceptionClassID: req.ExceptionClassID, Signal: req.Signal,
	}
	for _, f := range req.RawFrames {
		if f.PCOffset == nil {
			return c, false
		}
		switch f.ImageKind {
		case "host", "engine", "release":
		case "vmcode":
			if c.PatchNumber == 0 {
				return c, false
			}
		default:
			return c, false
		}
		c.RawFrames = append(c.RawFrames, db.CrashFrame{ImageKind: f.ImageKind, PCOffset: *f.PCOffset})
	}
	// Group on the normalized input before adding timestamps or optional symbols.
	signature, err := json.Marshal(c)
	if err != nil {
		return c, false
	}
	c.Signature = fmt.Sprintf("%x", sha256.Sum256(signature))
	c.OccurredAt = req.OccurredAt.UTC()
	return c, true
}

func (h *CrashHandler) Ingest(w http.ResponseWriter, r *http.Request) {
	app, ok := h.access(w, r, true)
	if !ok {
		return
	}
	var req crashRequest
	if !decodeCrashBody(w, r, &req) {
		return
	}
	c, ok := req.record()
	if !ok {
		respondError(w, 400, "Invalid crash metadata or stack frames", nil)
		return
	}
	h.symbolicate(r.Context(), app.ID, &c)
	first := c.RawFrames[0]
	c.Title = fmt.Sprintf("%s + 0x%x", first.ImageKind, first.PCOffset)
	if len(c.ResolvedFrames) > 0 && c.ResolvedFrames[0].Symbol != "" {
		c.Title = c.ResolvedFrames[0].Symbol
	}
	switch {
	case c.Signal != nil:
		c.Title = fmt.Sprintf("Signal %d in %s", *c.Signal, c.Title)
	case c.ExceptionClassID != nil:
		c.Title = fmt.Sprintf("Exception %d in %s", *c.ExceptionClassID, c.Title)
	}
	receipt, err := h.DB.RecordCrash(r.Context(), app, c)
	if db.NoRow(err) {
		respondError(w, 404, "Matching app build not found", nil)
		return
	}
	if err != nil {
		respondError(w, 500, "Failed to store crash", nil)
		return
	}
	respondJSON(w, 201, receipt)
}

func crashInt(q url.Values, key string, min, max, defaultValue int) (int, bool) {
	if !q.Has(key) {
		return defaultValue, true
	}
	v, err := strconv.Atoi(q.Get(key))
	return v, err == nil && v >= min && v <= max && len(q[key]) == 1
}

func crashFilters(q url.Values) (db.CrashFilter, bool) {
	id, ok := crashInt(q, "release_id", 1, math.MaxInt32, 0)
	f := db.CrashFilter{ReleaseID: id, Platform: q.Get("platform"), BeforeID: math.MaxInt64}
	return f, ok && (!q.Has("platform") || len(q["platform"]) == 1 && crashPlatform(f.Platform))
}

func (h *CrashHandler) Summary(w http.ResponseWriter, r *http.Request) {
	app, ok := h.access(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	f, ok := crashFilters(q)
	if !ok {
		respondError(w, 400, "Invalid release or platform filter", nil)
		return
	}
	if q.Has("since") {
		since, err := time.Parse(time.RFC3339Nano, q.Get("since"))
		if err != nil || len(q["since"]) != 1 {
			respondError(w, 400, "since must be an RFC 3339 timestamp", nil)
			return
		}
		f.SinceUS = since.UnixMicro()
	}
	summary, err := h.DB.CrashSummary(r.Context(), app, f)
	if err != nil {
		respondError(w, 500, "Failed to load crash summary", nil)
		return
	}
	respondJSON(w, 200, summary)
}

func (h *CrashHandler) Groups(w http.ResponseWriter, r *http.Request) {
	app, ok := h.access(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	f, valid := crashFilters(q)
	patch, patchOK := crashInt(q, "patch_number", 0, math.MaxInt32, -1)
	limit, limitOK := crashInt(q, "per_page", 1, 100, 25)
	if !valid || !patchOK || !limitOK {
		respondError(w, 400, "Invalid crash group filters or page size", nil)
		return
	}
	f.PatchNumber, f.Limit = patch, limit+1
	if q.Has("cursor") {
		raw, err := base64.RawURLEncoding.DecodeString(q.Get("cursor"))
		id, parseErr := strconv.ParseInt(string(raw), 10, 64)
		if err != nil || parseErr != nil || id < 1 || len(q["cursor"]) != 1 {
			respondError(w, 400, "Invalid crash group cursor", nil)
			return
		}
		f.BeforeID = id
	}
	groups, err := h.DB.CrashGroups(r.Context(), app, f)
	if err != nil {
		respondError(w, 500, "Failed to load crash groups", nil)
		return
	}
	page := struct {
		Groups     []db.CrashGroup `json:"groups"`
		NextCursor string          `json:"next_cursor,omitempty"`
	}{Groups: groups}
	if len(groups) > limit {
		page.Groups = groups[:limit]
		page.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(groups[limit-1].ID, 10)))
	}
	respondJSON(w, 200, page)
}

func (h *CrashHandler) Group(w http.ResponseWriter, r *http.Request) {
	app, ok := h.access(w, r, false)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "groupId"), 10, 64)
	limit, ok := crashInt(r.URL.Query(), "events_limit", 1, 100, 10)
	if err != nil || id < 1 || !ok {
		respondError(w, 400, "Invalid crash group ID or events limit", nil)
		return
	}
	detail, err := h.DB.CrashDetail(r.Context(), app, id, limit)
	if db.NoRow(err) {
		respondError(w, 404, "Crash group not found", nil)
		return
	}
	if err != nil {
		respondError(w, 500, "Failed to load crash group", nil)
		return
	}
	respondJSON(w, 200, detail)
}
