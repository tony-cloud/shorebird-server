package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/db"
)

type directoryHandler struct {
	store  db.DirectoryStore
	github *http.Client
}

func registerDirectoryRoutes(r chi.Router, database db.Store) {
	h := directoryHandler{store: database, github: &http.Client{Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	h.routes(r)
}

func (h directoryHandler) routes(r chi.Router) {
	r.Get("/enterprises", h.read("enterprises"))
	const enterprise = "/enterprises/{enterpriseId}"
	r.Get(enterprise, h.read(""))
	for _, resource := range []string{"organizations", "members", "guests", "apps", "service-accounts", "audit-logs", "billing", "billing/organizations"} {
		r.Get(enterprise+"/"+resource, h.read(resource))
	}
	r.Get(enterprise+"/organizations/{orgId}/members", h.read("organization_members"))
	r.Patch(enterprise+"/members/{userId}", h.role)
	const accounts = "/organizations/{orgId}/service-accounts"
	const account = accounts + "/{serviceAccountId}"
	r.Get(accounts, h.service("list"))
	r.Post(accounts, h.service("create"))
	r.Patch(account, h.service("update"))
	r.Delete(account, h.service("delete"))
	r.Get(account+"/trust-rules", h.service("rules"))
	r.Post(account+"/trust-rules", h.service("create_rule"))
	r.Delete(account+"/trust-rules/{ruleId}", h.service("delete_rule"))
	r.Get(account+"/keys", h.service("keys"))
	r.Post(account+"/keys", h.service("create_key"))
	r.Delete(account+"/keys/{keyId}", h.service("revoke_key"))
}

func directoryFailure(w http.ResponseWriter, err error) {
	var code db.DirectoryError
	if !errors.As(err, &code) {
		respondCodedError(w, 424, "directory_database_error", "Could not read or update the directory.")
		return
	}
	status := 400
	switch code {
	case "enterprise_not_found", "enterprise_member_not_found", "enterprise_organization_not_found", "organization_membership_guard_error", "service_account_not_found", "service_account_trust_rule_not_found", "service_account_key_not_found":
		status = 404
	case "enterprise_admin_required", "enterprise_owner_required", "enterprise_billing_required", "service_account_forbidden", "personal_access_token_forbidden":
		status = 403
	case "enterprise_last_owner", "service_account_trust_rule_exists":
		status = 409
	case "github_unavailable":
		status = 503
	}
	message := strings.ReplaceAll(string(code), "_", " ")
	if code == "enterprise_last_owner" {
		message = "Assign another owner before changing this role."
	}
	if code == "github_unavailable" {
		message = "Could not resolve the GitHub owner. Try again later."
	}
	respondCodedError(w, status, string(code), message)
}

func directoryPage(r *http.Request, optional bool) (db.DirectoryPage, error) {
	query := r.URL.Query()
	var p db.DirectoryPage
	if optional && !query.Has("page") && !query.Has("per_page") && !query.Has("cursor") {
		return p, nil
	}
	p.Limit, _ = strconv.Atoi(query.Get("per_page"))
	if p.Limit <= 0 {
		p.Limit = 30
	}
	if p.Limit > 100 {
		p.Limit = 100
	}
	if query.Has("cursor") {
		if query.Has("page") {
			return p, db.DirectoryError("invalid_page")
		}
		raw, err := base64.RawURLEncoding.DecodeString(query.Get("cursor"))
		if err != nil || !strings.HasPrefix(string(raw), "d:") {
			return p, db.DirectoryError("invalid_cursor")
		}
		p.Offset, err = strconv.Atoi(string(raw[2:]))
		if err != nil || p.Offset < 0 || p.Offset > math.MaxInt-100 {
			return p, db.DirectoryError("invalid_cursor")
		}
	} else if page, err := strconv.Atoi(query.Get("page")); err == nil && page > 1 {
		if page > math.MaxInt/p.Limit {
			return p, db.DirectoryError("invalid_page")
		}
		p.Offset = (page - 1) * p.Limit
	}
	return p, nil
}

func directoryResponse(w http.ResponseWriter, status int, result db.DirectoryResult, poll bool, err error) {
	if err != nil {
		directoryFailure(w, err)
		return
	}
	if status == 204 {
		w.WriteHeader(status)
		return
	}
	if result.Next > 0 || poll {
		result.Body["next_cursor"] = base64.RawURLEncoding.EncodeToString([]byte("d:" + strconv.Itoa(result.Next)))
	}
	respondJSON(w, status, result.Body)
}

func directoryBody(w http.ResponseWriter, r *http.Request, target any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	dec.DisallowUnknownFields()
	return dec.Decode(target) == nil && dec.Decode(new(any)) == io.EOF
}

func directoryID(r *http.Request, key string) int {
	id, err := strconv.ParseInt(chi.URLParam(r, key), 10, 32)
	if err != nil || id <= 0 {
		return 0
	}
	return int(id)
}

func (h directoryHandler) read(resource string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page, err := directoryPage(r, false)
		if err != nil {
			directoryFailure(w, err)
			return
		}
		args := r.URL.Query()
		q := db.EnterpriseQuery{Actor: middleware.GetClaims(r).UserID, Resource: resource, ID: directoryID(r, "enterpriseId"),
			Organization: directoryID(r, "orgId"), Sort: args.Get("sort"), Removed: args.Get("removed") == "true", DirectoryPage: page}
		if resource == "audit-logs" {
			q.Asc = args.Get("order") == "asc"
			if order := args.Get("order"); order != "" && order != "desc" && !q.Asc {
				directoryFailure(w, db.DirectoryError("invalid_order"))
				return
			}
			q.Operation = args.Get("operation")
			q.AppID = args.Get("appId")
			if args.Has("actorId") {
				q.ActorID, err = strconv.Atoi(args.Get("actorId"))
				if err != nil || q.ActorID < 1 {
					directoryFailure(w, db.DirectoryError("invalid_actor"))
					return
				}
			}
			for key, dest := range map[string]**time.Time{"startDate": &q.Start, "endDate": &q.End} {
				if args.Has(key) {
					value, err := time.Parse(time.RFC3339Nano, args.Get(key))
					if err != nil {
						directoryFailure(w, db.DirectoryError("invalid_date"))
						return
					}
					*dest = &value
				}
			}
		}
		result, err := h.store.Enterprise(r.Context(), q)
		directoryResponse(w, 200, result, q.Asc, err)
	}
}

func (h directoryHandler) role(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Role string `json:"role"`
	}
	if !directoryBody(w, r, &body) {
		directoryFailure(w, db.DirectoryError("enterprise_role_invalid"))
		return
	}
	user := directoryID(r, "userId")
	if err := h.store.SetEnterpriseRole(r.Context(), middleware.GetClaims(r).UserID, directoryID(r, "enterpriseId"), user, body.Role); err != nil {
		directoryFailure(w, err)
		return
	}
	respondJSON(w, 200, map[string]any{"user_id": user, "role": body.Role})
}
