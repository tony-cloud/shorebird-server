package handlers

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
)

const (
	exchangeGrant   = "urn:ietf:params:oauth:grant-type:token-exchange"
	idTokenType     = "urn:ietf:params:oauth:token-type:id_token"
	accessTokenType = "urn:ietf:params:oauth:token-type:access_token"
	projectPrefix   = "urn:shorebird:project:"
)

func exchangeError(w http.ResponseWriter, status int, code, description string) {
	respondJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func invalidExchange(w http.ResponseWriter) {
	exchangeError(w, http.StatusBadRequest, "invalid_request", "Invalid token exchange request")
}

// Catch incomplete exchanges and duplicate grants before a different grant
// can consume a code or rotate a refresh token.
func isExchangeRequest(r *http.Request) bool {
	return slices.Contains(r.PostForm["grant_type"], exchangeGrant) ||
		r.PostForm.Has("subject_token_type") || r.PostForm.Has("subject_token") ||
		(r.PostForm.Get("grant_type") == "" && r.URL.RawQuery != "")
}

func (h *AuthHandler) exchangeGitHubActions(w http.ResponseWriter, r *http.Request) {
	if h.GitHubActions.Audience() == "" {
		exchangeError(w, http.StatusBadRequest, "unsupported_grant_type", "Token exchange is disabled")
		return
	}
	form := r.PostForm
	if r.URL.RawQuery != "" || len(form) != 4 || len(form["grant_type"]) != 1 ||
		len(form["subject_token_type"]) != 1 || len(form["subject_token"]) != 1 || len(form["audience"]) != 1 ||
		form.Get("subject_token_type") != idTokenType || form.Get("subject_token") == "" {
		invalidExchange(w)
		return
	}
	id, ok := strings.CutPrefix(form.Get("audience"), projectPrefix)
	org, err := strconv.ParseUint(id, 10, 31)
	if !ok || err != nil || org == 0 {
		exchangeError(w, http.StatusBadRequest, "invalid_target", "Invalid project audience")
		return
	}
	subject, err := h.GitHubActions.Verify(r.Context(), form.Get("subject_token"))
	if errors.Is(err, auth.ErrGitHubKeysUnavailable) {
		exchangeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "GitHub signing keys are unavailable")
		return
	}
	if err != nil {
		invalidExchange(w)
		return
	}
	in, ok := actionsJob(subject)
	if !ok {
		invalidExchange(w)
		return
	}
	in.OrganizationID, in.Audience = int(org), h.GitHubActions.Audience()
	secret, err := auth.GenerateRefreshToken()
	if err != nil {
		exchangeError(w, http.StatusInternalServerError, "server_error", "Could not issue an access token")
		return
	}
	bearer := auth.GitHubActionsTokenPrefix + secret
	in.TokenHash = auth.TokenHash(bearer)
	if err := h.DB.ExchangeGitHubActions(r.Context(), in); err != nil {
		if db.NoRow(err) {
			invalidExchange(w)
		} else {
			exchangeError(w, http.StatusInternalServerError, "server_error", "Could not issue an access token")
		}
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"access_token": bearer, "token_type": "Bearer", "issued_token_type": accessTokenType,
		"expires_in": int(db.GitHubActionsLifetime.Seconds()),
	})
}

var workflowDelimiter = regexp.MustCompile(`\.ya?ml@`)
var pinnedCommit = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

func validJobRef(ref string) bool {
	if !strings.HasPrefix(ref, "refs/") || strings.ContainsAny(ref, "~^:?*[\\") ||
		strings.Contains(ref, "..") || strings.Contains(ref, "@{") || strings.HasSuffix(ref, ".") ||
		strings.IndexFunc(ref, unicode.IsSpace) >= 0 || strings.IndexFunc(ref, unicode.IsControl) >= 0 {
		return false
	}
	for name := range strings.SplitSeq(ref, "/") {
		if name == "" || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".lock") {
			return false
		}
	}
	return true
}

func actionsJob(s *auth.GitHubActionsSubject) (db.GitHubActionsExchange, bool) {
	owner, repo, _ := strings.Cut(s.Repository, "/")
	calledOwner, rest, _ := strings.Cut(s.JobWorkflowRef, "/")
	calledRepo, rest, _ := strings.Cut(rest, "/")
	delimiters := workflowDelimiter.FindAllStringIndex(rest, 2)
	if len(delimiters) != 1 {
		return db.GitHubActionsExchange{}, false
	}
	split := delimiters[0][1]
	workflow, version := rest[:split-1], rest[split:]
	// A trust rule pins one owner and repository. The workflow path belongs
	// to the called job, while the branch or tag belongs to the caller.
	rule := githubRuleInput{Provider: "github", Owner: owner, Repository: repo, Workflow: workflow, Ref: &s.Ref}
	if s.Environment != "" {
		rule.Environment = &s.Environment
	}
	if !rule.valid() || !validJobRef(s.Ref) || len(workflow) > 255 ||
		(s.Owner != "" && (!githubOwner.MatchString(s.Owner) || !strings.EqualFold(owner, s.Owner))) ||
		!githubOwner.MatchString(calledOwner) || !strings.EqualFold(owner, calledOwner) ||
		!githubRepository.MatchString(calledRepo) || !strings.EqualFold(repo, calledRepo) ||
		(!validJobRef(version) && !pinnedCommit.MatchString(version)) {
		return db.GitHubActionsExchange{}, false
	}
	return db.GitHubActionsExchange{
		Owner: owner, OwnerID: s.OwnerID, Repository: repo, Workflow: workflow,
		Environment: s.Environment, Ref: s.Ref, ReplayHash: s.ReplayHash, SubjectExpiresAt: s.ExpiresAt,
	}, true
}
