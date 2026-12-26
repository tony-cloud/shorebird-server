package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/selection"
	v3 "github.com/shorebird-server/internal/selection/v3"
	"github.com/shorebird-server/internal/storage"
)

type obj = v3.Object
type v3Service struct {
	db      db.Store
	storage storage.Store
	config  *V3Config
}
type v3Refusal struct{ error }

func stop(err error) {
	if err != nil {
		panic(v3Refusal{err})
	}
}
func get[T any](v T, e error) T { stop(e); return v }
func need(ok bool, code v3.Error) {
	if !ok {
		stop(code)
	}
}
func guarded(f func()) (err error) {
	defer func() {
		if x := recover(); x != nil {
			if e, ok := x.(v3Refusal); ok {
				err = e.error
			} else {
				panic(x)
			}
		}
	}()
	f()
	return
}
func val(o obj, k string) string { x, _ := o[k].(string); return x }
func num(v any) int64            { x, e := strconv.ParseInt(v.(string), 10, 64); stop(e); return x }
func dec(i int64) string         { return strconv.FormatInt(i, 10) }
func readObj(s string) obj {
	var o obj
	d := json.NewDecoder(bytes.NewBufferString(s))
	d.UseNumber()
	stop(d.Decode(&o))
	return o
}
func data(o obj) string  { return string(v3.Canonical(o)) }
func same(a, b any) bool { return bytes.Equal(v3.Canonical(a), v3.Canonical(b)) }
func elems(v any) []obj {
	rows := v.([]any)
	out := make([]obj, len(rows))
	for i, item := range rows {
		out[i] = item.(obj)
	}
	return out
}
func reqBody(r *http.Request, kind string, limit int) obj {
	need(r.ContentLength <= int64(limit), "too_large")
	raw := get(io.ReadAll(io.LimitReader(r.Body, int64(limit+1))))
	need(len(raw) <= limit, "too_large")
	return get(v3.Parse(kind, raw, limit))
}
func v3Error(w http.ResponseWriter, err error) {
	if errors.Is(err, db.ErrPatchGroupName) || errors.Is(err, db.ErrPatchGroupLimit) {
		patchGroupFailure(w, err)
		return
	}
	status, code := 503, "service_unavailable"
	var e v3.Error
	if errors.As(err, &e) {
		code = e.Error()
		switch e {
		case "not_found":
			status = http.StatusNotFound
		case "too_large":
			status = 413
		case "malformed":
			status = 400
		case "key_unavailable", "storage_unavailable":
			status = 503
		case "app_archived", "entitlement_denied", "challenge_invalid", "trust_development", "signer_role", "signer_revoked":
			status = 403
		default:
			status = 409
		}
	}
	if errors.Is(err, db.ErrServiceOrganization) {
		status, code = http.StatusForbidden, "entitlement_denied"
	}
	if errors.Is(err, db.ErrSelectionProtocol) {
		status, code = 409, "selection_protocol_mismatch"
	}
	respondCodedError(w, status, code, code)
}

type operation struct {
	svc              *v3Service
	r                *http.Request
	release          *db.ReleaseRow
	principal, route string
	requireActive    bool
	body             obj
	app              V3AppConfig
	cfg              V3ReleaseConfig
}

func (s *v3Service) op(r *http.Request, release *db.ReleaseRow) *operation {
	need(s != nil && s.config != nil, "trust_unverified")
	app, ok := s.config.Apps[release.AppID.String()]
	need(ok && release.SelectionProtocol == 3, "trust_unverified")
	cfg := app.Releases[release.Version]
	o := &operation{svc: s, r: r, release: release, route: r.Method + " " + r.URL.Path, app: app, cfg: cfg}
	if service := middleware.GetServiceAccount(r); service != nil {
		o.principal = "service:" + dec(service.ID)
	} else if c := middleware.GetClaims(r); c != nil {
		o.principal = strconv.Itoa(c.UserID)
	}
	return o
}
func (o *operation) tx(f func(*db.AuthorityTx)) {
	transact := o.svc.db.AuthorityTransaction
	if _, grouped := o.body["patch_groups"]; grouped {
		transact = o.svc.db.GroupedAuthorityTransaction
	}
	stop(transact(o.r.Context(), o.release.ID, func(tx *db.AuthorityTx) error {
		return guarded(func() {
			need(tx.Release.AppID == o.release.AppID && tx.Release.Version == o.release.Version, "scope_mismatch")
			if o.requireActive {
				// Check again on the final transaction after external key or
				// storage work, before issuing a grant or delivering a key.
				var archived bool
				stop(tx.Row(`SELECT archived_at IS NOT NULL FROM apps WHERE id=$1`, o.release.AppID.String()).Scan(&archived))
				need(!archived, "app_archived")
			}
			f(tx)
		})
	}))
}
func (o *operation) opts(now int64, live bool) v3.VerifyOptions {
	return v3.VerifyOptions{Pin: get(base64.StdEncoding.DecodeString(o.app.Root)), Floor: o.app.Minimum, Now: now, Live: live}
}
func (o *operation) head(tx *db.AuthorityTx, live bool) (obj, *v3.Authority) {
	var generation int64
	var digest, raw string
	e := tx.Row(`SELECT generation,digest,document FROM v3_authorities WHERE release_id=$1 ORDER BY generation DESC LIMIT 1`, o.release.ID).Scan(&generation, &digest, &raw)
	if db.NoRow(e) {
		return nil, nil
	}
	stop(e)
	d := get(v3.Parse("authority-response", []byte(raw), v3.Control))
	a := get(v3.VerifyAuthority(d["delegation"].(obj), d["trust"].(obj), o.opts(time.Now().Unix(), live)))
	need(a.Digest == digest && a.Payload["generation"] == dec(generation), "trust_unverified")
	release := a.Payload["release"].(obj)
	need(release["app_id"] == o.release.AppID.String() && release["release_version"] == o.release.Version, "scope_mismatch")
	return d, a
}
func (o *operation) authority(tx *db.AuthorityTx, live bool) (obj, *v3.Authority) {
	d, a := o.head(tx, live)
	need(a != nil, "trust_unverified")
	return d, a
}
func (o *operation) receipt(tx *db.AuthorityTx) (obj, bool) {
	id := val(o.body, "request_id")
	if id == "" {
		return nil, false
	}
	var raw, digest string
	e := tx.Row(`SELECT digest,receipt FROM v3_receipts WHERE release_id=$1 AND principal=$2 AND route=$3 AND request_id=$4`, o.release.ID, o.principal, o.route, id).Scan(&digest, &raw)
	if db.NoRow(e) {
		return nil, false
	}
	stop(e)
	need(v3.Hash(v3.Canonical(o.body)) == digest, "selection_conflict")
	return readObj(raw), true
}
func (o *operation) mutation(f func(*db.AuthorityTx, *v3.Authority) obj) obj {
	var result obj
	o.tx(func(tx *db.AuthorityTx) {
		if rec, ok := o.receipt(tx); ok {
			result = rec
			return
		}
		_, a := o.authority(tx, true)
		need(o.body["expected_generation"] == a.Payload["generation"] && o.body["expected_delegation_sha256"] == a.Digest, "authority_conflict")
		result = f(tx, a)
		result["version"] = 3
		result["generation"] = a.Payload["generation"]
		result["delegation_sha256"] = a.Digest
		result["request_id"] = o.body["request_id"]
		stop(tx.Exec(`INSERT INTO v3_receipts(release_id,principal,route,request_id,digest,receipt) VALUES($1,$2,$3,$4,$5,$6)`, o.release.ID, o.principal, o.route, o.body["request_id"], v3.Hash(v3.Canonical(o.body)), data(result)))
	})
	return result
}
func pathID(s string) int {
	id, err := strconv.Atoi(s)
	need(err == nil && id > 0 && strconv.Itoa(id) == s, "malformed")
	return id
}
func (s *v3Service) editor(kind string, fn func(*operation) obj) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		budget := 30 * time.Second
		if kind == "authority-put" || kind == "artifact-finalize-request" {
			budget = 5 * time.Minute
		}
		ctx, cancel := context.WithTimeout(r.Context(), budget)
		defer cancel()
		r = r.WithContext(ctx)
		controller := http.NewResponseController(w)
		_ = controller.SetWriteDeadline(time.Now().Add(budget))
		app, e := uuid.Parse(chi.URLParam(r, "appId"))
		if e != nil {
			v3Error(w, v3.Error("malformed"))
			return
		}
		if _, ok := requireAppAccess(w, r, s.db, app, kind != "authority-get"); !ok {
			return
		}
		var response obj
		e = guarded(func() {
			rid, pid := chi.URLParam(r, "releaseId"), chi.URLParam(r, "patchId")
			var id int
			if rid != "" {
				id = pathID(rid)
			}
			if pid != "" {
				p := get(s.db.GetPatchByID(r.Context(), pathID(pid)))
				need(id == 0 || id == p.ReleaseID, "scope_mismatch")
				id = p.ReleaseID
			}
			rel := get(s.db.GetReleaseByID(r.Context(), id))
			need(rel.AppID == app, "entitlement_denied")
			op := s.op(r, rel)
			if kind != "authority-get" {
				limit := v3.Control
				if kind == "authority-put" {
					limit = v3.Admission
				}
				op.body = reqBody(r, kind, limit)
			}
			switch kind {
			case "reserve-request", "artifact-create-request", "artifact-finalize-request":
				op.requireActive = true
			case "activation-request":
				op.requireActive = op.body["status"] == "active"
			case "patch-eligibility-request":
				op.requireActive = op.body["action"] != "rollback"
			}
			response = fn(op)
		})
		w.Header().Set("Cache-Control", "no-store")
		if e != nil {
			v3Error(w, e)
			return
		}
		respondJSON(w, 200, response)
	}
}
func (s *v3Service) device(kind string, fn func(*operation) obj) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		r = r.WithContext(ctx)
		w.Header().Set("Cache-Control", "no-store")
		var result obj
		e := guarded(func() {
			b := reqBody(r, kind, v3.Device)
			scope := b
			if kind == "check-request" {
				scope = b["request"].(obj)
			} else if kind == "redemption-request" {
				scope = b["challenge"].(obj)
			}
			id := get(uuid.Parse(scope["app_id"].(string)))
			rel := get(s.db.GetReleaseByAppIDAndVersion(r.Context(), id, scope["release_version"].(string)))
			op := s.op(r, rel)
			op.requireActive = kind != "authority-request"
			op.body = b
			result = fn(op)
		})
		if e != nil {
			v3Error(w, e)
			return
		}
		respondJSON(w, 200, result)
	}
}
func (o *operation) publicAuthority() obj {
	var out obj
	o.tx(func(tx *db.AuthorityTx) { out, _ = o.authority(tx, false) })
	return out
}
func (o *operation) target(tx *db.AuthorityTx, id string) obj {
	var raw string
	e := tx.Row(`SELECT document FROM v3_targets WHERE release_id=$1 AND target_id=$2`, o.release.ID, id).Scan(&raw)
	if db.NoRow(e) {
		stop(v3.Error("scope_mismatch"))
	}
	stop(e)
	return readObj(raw)
}
func (o *operation) editorReply(tx *db.AuthorityTx, d obj, a *v3.Authority) obj {
	targets := []any{}
	for _, t := range elems(a.Payload["targets"]) {
		id := v3.TargetID(a.Payload["release"].(obj), t)
		proof := o.target(tx, id)
		targets = append(targets, obj{"target_id": id, "release_artifact_id": proof["release_artifact_id"], "supplement_artifact_id": proof["supplement_artifact_id"]})
	}
	return obj{"trust": d["trust"], "delegation": d["delegation"], "targets": targets}
}
func (o *operation) editorAuthority() obj {
	var result obj
	o.tx(func(tx *db.AuthorityTx) {
		d, a := o.head(tx, false)
		need(a != nil, "not_found")
		result = o.editorReply(tx, d, a)
	})
	return result
}

type boundedObject struct {
	io.Reader
	io.Closer
}

func readStored(ctx context.Context, s storage.Store, key string, n int64) io.ReadCloser {
	r, e := s.GetObject(ctx, key, false)
	if e != nil {
		stop(v3.Error("storage_unavailable"))
	}
	return boundedObject{io.LimitReader(r, n+1), r}
}

func (s *v3Service) releaseRoute(kind string, fn func(*operation) obj, legacy http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var rel *db.ReleaseRow
		err := guarded(func() {
			rid, pid := chi.URLParam(r, "releaseId"), chi.URLParam(r, "patchId")
			var id int
			if rid != "" {
				id = pathID(rid)
			} else {
				patch := get(s.db.GetPatchByID(r.Context(), pathID(pid)))
				id = patch.ReleaseID
			}
			rel = get(s.db.GetReleaseByID(r.Context(), id))
		})
		if err != nil {
			if db.NoRow(err) {
				respondCodedError(w, 404, "not_found", "not_found")
			} else {
				v3Error(w, err)
			}
			return
		}
		if rel.SelectionProtocol == 3 {
			s.editor(kind, fn)(w, r)
			return
		}
		legacy(w, r)
	}
}
func (s *v3Service) deviceRoute(legacy http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > selection.MaxJSON {
			v3Error(w, v3.Error("too_large"))
			return
		}
		raw, e := io.ReadAll(io.LimitReader(r.Body, selection.MaxJSON+1))
		r.Body.Close()
		if e != nil || len(raw) > selection.MaxJSON {
			v3Error(w, v3.Error("too_large"))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var tag struct {
			Version int `json:"selection_protocol"`
		}
		if json.Unmarshal(raw, &tag) == nil && tag.Version == 3 {
			if len(raw) > v3.Device {
				v3Error(w, v3.Error("too_large"))
				return
			}
			s.device("check-request", (*operation).check)(w, r)
			return
		}
		legacy(w, r)
	}
}
