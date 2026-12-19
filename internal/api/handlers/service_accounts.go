package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/db"
)

type githubRuleInput struct {
	Provider    string  `json:"provider"`
	Owner       string  `json:"repository_owner"`
	Repository  string  `json:"repository_name"`
	Workflow    string  `json:"workflow_path"`
	Environment *string `json:"environment"`
	Ref         *string `json:"ref_pattern"`
}

var githubOwner = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
var githubRepository = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
var githubWorkflow = regexp.MustCompile(`^\.github/workflows/[^/\\]+\.ya?ml$`)

func (g githubRuleInput) valid() bool {
	if g.Provider != "github" || !githubOwner.MatchString(g.Owner) || !githubRepository.MatchString(g.Repository) ||
		g.Repository == "." || g.Repository == ".." || !githubWorkflow.MatchString(g.Workflow) ||
		strings.Contains(g.Workflow, "..") || strings.IndexFunc(g.Workflow, unicode.IsControl) >= 0 {
		return false
	}
	if g.Environment != nil {
		e := *g.Environment
		if e == "" || strings.TrimSpace(e) != e || utf8.RuneCountInString(e) > 255 || strings.IndexFunc(e, unicode.IsControl) >= 0 {
			return false
		}
	}
	if g.Ref != nil {
		ref := *g.Ref
		prefix := strings.TrimSuffix(ref, "*")
		if !strings.HasPrefix(prefix, "refs/") || len(prefix) <= len("refs/") || utf8.RuneCountInString(ref) > 255 ||
			strings.Contains(prefix, "*") || strings.IndexFunc(ref, unicode.IsSpace) >= 0 || strings.IndexFunc(ref, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

func (h directoryHandler) resolveOwner(ctx context.Context, owner string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/users/"+owner, nil)
	if err != nil {
		return 0, db.DirectoryError("github_unavailable")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "shorebird-server")
	response, err := h.github.Do(req)
	if err != nil {
		return 0, db.DirectoryError("github_unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode == 404 {
		return 0, db.DirectoryError("github_owner_not_found")
	}
	var result struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	}
	if response.StatusCode != 200 || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result) != nil ||
		result.ID <= 0 || !strings.EqualFold(result.Login, owner) {
		return 0, db.DirectoryError("github_unavailable")
	}
	return result.ID, nil
}

func (h directoryHandler) service(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		invalid := func() { directoryFailure(w, db.DirectoryError("service_account_bad_request")) }
		claims := middleware.GetClaims(r)
		if claims == nil {
			directoryFailure(w, db.DirectoryError("service_account_forbidden"))
			return
		}
		if action == "keys" || action == "create_key" || action == "revoke_key" {
			w.Header().Set("Cache-Control", "no-store")
		}
		q := db.ServiceQuery{Actor: claims.UserID, Organization: directoryID(r, "orgId"), Action: action}
		if q.Organization == 0 {
			directoryFailure(w, db.DirectoryError("organization_id_malformed"))
			return
		}
		_, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if r.Method != http.MethodGet && (claims.PresentedAsKey || strings.HasPrefix(token, "sb_api_")) {
			directoryFailure(w, db.DirectoryError("personal_access_token_forbidden"))
			return
		}
		if action == "create_key" && !claims.IsConsole() {
			directoryFailure(w, db.DirectoryError("service_account_forbidden"))
			return
		}
		var err error
		if action != "list" && action != "create" {
			q.Account, err = strconv.ParseInt(chi.URLParam(r, "serviceAccountId"), 10, 64)
			if err != nil || q.Account < 1 {
				invalid()
				return
			}
		}
		var secret string
		status := 200
		switch action {
		case "list", "keys", "rules":
			q.DirectoryPage, err = directoryPage(r, true)
			if err != nil {
				directoryFailure(w, err)
				return
			}
		case "create_key":
			var ok bool
			q.Key, secret, ok = prepareKey(w, r)
			if !ok {
				return
			}
			status = http.StatusCreated
		case "delete_rule", "revoke_key":
			key, bits := "ruleId", 32
			if action == "revoke_key" {
				key, bits = "keyId", 64
			}
			q.Target, err = strconv.ParseInt(chi.URLParam(r, key), 10, bits)
			if err != nil || q.Target < 1 {
				invalid()
				return
			}
			status = 204
		case "delete":
			status = 204
		case "create":
			body := struct {
				Name string  `json:"name"`
				Role *string `json:"role"`
			}{}
			if !directoryBody(w, r, &body) {
				invalid()
				return
			}
			q.Name = body.Name
			q.Role = "developer"
			if body.Role != nil {
				q.Role = *body.Role
			}
			status = 201
		case "update":
			var body struct {
				Role string `json:"role"`
			}
			if !directoryBody(w, r, &body) {
				invalid()
				return
			}
			q.Role = body.Role
		case "create_rule":
			var input githubRuleInput
			if !directoryBody(w, r, &input) || !input.valid() {
				invalid()
				return
			}
			// Check scope before making a network request, and again in the insert transaction.
			check := q
			check.Action = "check"
			if _, err := h.store.ServiceAccounts(r.Context(), check); err != nil {
				directoryFailure(w, err)
				return
			}
			id, err := h.resolveOwner(r.Context(), input.Owner)
			if err != nil {
				directoryFailure(w, err)
				return
			}
			q.Rule = db.GithubRule{Owner: input.Owner, OwnerID: id, Repository: input.Repository, Workflow: input.Workflow,
				Environment: input.Environment, Ref: input.Ref}
			status = 201
		}
		result, err := h.store.ServiceAccounts(r.Context(), q)
		if err == nil && action == "create_key" {
			result.Body["api_key"] = secret
		}
		directoryResponse(w, status, result, false, err)
	}
}
