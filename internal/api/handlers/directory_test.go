package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/shorebird-server/internal/api/middleware"
	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
)

type directoryTransport func(*http.Request) (*http.Response, error)

func (f directoryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func directoryFixture(t *testing.T, transport http.RoundTripper) (func(int, string, string, string, int) map[string]any, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "directory.sqlite")
	s, err := db.NewSqliteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	raw, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	_, err = raw.Exec(`
        INSERT INTO users(id,email,name,password_hash,is_admin) VALUES
        (1,'root@example.test','Root','x',1),(2,'owner@example.test','Owner','x',0),
        (3,'admin@example.test','Admin','x',0),(4,'member@example.test','Member','x',0),
        (5,'guest@example.test','Guest','x',0),(6,'former@example.test','Former','x',0);
        INSERT INTO organizations(id,name) VALUES(1,'Engineering'),(2,'Other');
        INSERT INTO enterprises(id,name) VALUES(1,'Enterprise'),(2,'Other enterprise');
        INSERT INTO enterprise_domains(domain,enterprise_id) VALUES('example.test',1);
        INSERT INTO enterprise_organizations(enterprise_id,organization_id) VALUES(1,1),(2,2);
        INSERT INTO enterprise_memberships(enterprise_id,user_id,role) VALUES(1,2,'owner'),(1,3,'admin'),(1,4,'member'),(1,6,'owner'),(2,1,'owner');
        UPDATE enterprise_memberships SET removed_at=CURRENT_TIMESTAMP WHERE user_id=6;
        INSERT INTO organization_memberships(organization_id,user_id,role) VALUES(1,3,'admin'),(1,4,'member'),(1,5,'member'),(2,3,'admin');
        INSERT INTO apps(id,organization_id,display_name) VALUES('a',1,'Visible'),('b',2,'Secret');`)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	h := directoryHandler{store: s, github: &http.Client{Transport: transport}}
	h.routes(r)
	return func(actor int, method, path, body string, status int) map[string]any {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(context.WithValue(req.Context(), middleware.ClaimsKey, &auth.Claims{UserID: actor}))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s as %d: got %d %s, want %d", method, path, actor, w.Code, w.Body, status)
		}
		result := map[string]any{}
		if status != 204 {
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}, raw
}

func TestDirectoryEnterprise(t *testing.T) {
	call, raw := directoryFixture(t, nil)
	const prefix = "/enterprises/1"
	for _, actor := range []int{1, 5, 6} {
		call(actor, "GET", prefix, "", 404)
	}
	call(4, "GET", prefix, "", 403)
	call(3, "GET", prefix+"/billing", "", 403)
	if result := call(2, "GET", prefix+"/billing", "", 200); result["has_billing_account"] != false || result["plan"] != nil {
		t.Fatal(result)
	}
	if result := call(5, "GET", "/enterprises", "", 200); result["total_count"] != float64(0) {
		t.Fatal(result)
	}
	if result := call(2, "GET", prefix, "", 200); fmt.Sprint(result["domains"]) != "[example.test]" {
		t.Fatal(result)
	}
	for path, count := range map[string]int{"/apps": 1, "/organizations": 1, "/organizations/1/members": 3, "/members": 3, "/guests": 1, "/members?removed=true": 1} {
		result := call(2, "GET", prefix+path, "", 200)
		if result["total_count"] != float64(count) || strings.Contains(fmt.Sprint(result), "Secret") {
			t.Fatal(result)
		}
	}
	call(2, "GET", prefix+"/organizations/2/members", "", 404)
	call(2, "GET", prefix+"/members?sort=invalid", "", 400)
	call(2, "GET", prefix+"/members?cursor=bad", "", 400)
	page := call(2, "GET", prefix+"/members?per_page=1", "", 200)
	next := call(2, "GET", prefix+"/members?per_page=1&cursor="+page["next_cursor"].(string), "", 200)
	if fmt.Sprint(page["members"]) == fmt.Sprint(next["members"]) || len(next["teams"].([]any)) != 1 {
		t.Fatal(page, next)
	}
	const role = `{"role":"admin"}`
	call(3, "PATCH", prefix+"/members/4", role, 403)
	call(2, "PATCH", prefix+"/members/6", role, 404)
	call(2, "PATCH", prefix+"/members/5", role, 404)
	call(2, "PATCH", prefix+"/members/2", role, 409)
	call(2, "PATCH", prefix+"/members/4", role, 200)
	call(4, "GET", prefix, "", 200)
	var orgRole string
	if err := raw.QueryRow("SELECT role FROM organization_memberships WHERE user_id=4").Scan(&orgRole); err != nil || orgRole != "member" {
		t.Fatal(orgRole, err)
	}
	result := call(2, "GET", prefix+"/audit-logs?operation=enterprise.member.role&actorId=2", "", 200)
	if len(result["data"].([]any)) != 1 {
		t.Fatal(result)
	}
	result = call(2, "GET", prefix+"/audit-logs?operation=organization.member.add", "", 200)
	if len(result["data"].([]any)) != 3 {
		t.Fatal(result)
	}
	result = call(2, "GET", prefix+"/audit-logs?order=asc", "", 200)
	if result["next_cursor"] == nil {
		t.Fatal(result)
	}
	if _, err := raw.Exec("CREATE TRIGGER stop_log BEFORE INSERT ON directory_audit BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	call(2, "PATCH", prefix+"/members/4", `{"role":"member"}`, 424)
	call(4, "GET", prefix, "", 200)
}

func TestDirectoryServiceAccounts(t *testing.T) {
	lookups := 0
	call, _ := directoryFixture(t, directoryTransport(func(r *http.Request) (*http.Response, error) {
		lookups++
		if r.URL.String() != "https://api.github.com/users/Example" {
			t.Fatalf("unexpected request %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":42,"login":"example"}`))}, nil
	}))
	const base = "/organizations/1/service-accounts"
	call(1, "GET", base, "", 404)
	call(2, "GET", base, "", 404)
	call(4, "GET", base, "", 403)
	call(3, "POST", base, `{"name":"ci","role":"admin"}`, 400)
	account := call(3, "POST", base, `{"name":" ci "}`, 201)
	if account["label"] != "ci[bot]" || account["role"] != "developer" {
		t.Fatal(account)
	}
	path := fmt.Sprintf("%s/%.0f", base, account["id"])
	call(3, "PATCH", path, `{"role":"owner"}`, 400)
	call(3, "PATCH", path, `{"role":"viewer"}`, 200)
	result := call(2, "GET", "/enterprises/1/service-accounts", "", 200)
	if result["total_count"] != float64(1) || len(result["teams"].([]any)) != 1 {
		t.Fatal(result)
	}
	rules := path + "/trust-rules"
	const valid = `{"provider":"github","repository_owner":"Example","repository_name":"apps","workflow_path":".github/workflows/release.yml","ref_pattern":"refs/heads/*","environment":"production"}`
	for _, bad := range []string{
		strings.Replace(valid, "release.yml", "../release.yml", 1),
		strings.Replace(valid, "refs/heads/*", "refs/*/main", 1),
		strings.Replace(valid, "production", " production", 1),
		strings.Replace(valid, "{", `{"repository_owner_id":42,`, 1),
	} {
		call(3, "POST", rules, bad, 400)
	}
	call(3, "POST", strings.Replace(rules, "organizations/1", "organizations/2", 1), valid, 404)
	if lookups != 0 {
		t.Fatalf("%d unauthorized lookups", lookups)
	}
	rule := call(3, "POST", rules, valid, 201)
	if rule["github"].(map[string]any)["repository_owner_id"] != float64(42) {
		t.Fatal(rule)
	}
	call(3, "POST", rules, valid, 409)
	result = call(3, "GET", rules, "", 200)
	if result["total_count"] != nil || len(result["trust_rules"].([]any)) != 1 {
		t.Fatal(result)
	}
	id := fmt.Sprintf("%s/%.0f", rules, rule["id"])
	call(3, "DELETE", id, "", 204)
	call(3, "DELETE", id, "", 404)
	call(3, "DELETE", path, "", 204)
	call(3, "GET", rules, "", 404)
}

func TestDirectoryPersonalKeyPresentation(t *testing.T) {
	r := chi.NewRouter()
	directoryHandler{}.routes(r)
	for _, scheme := range []string{"Bearer", "bearer", "BeArEr"} {
		req := httptest.NewRequest(http.MethodPost, "/organizations/1/service-accounts", strings.NewReader(`{"name":"ci"}`))
		req.Header.Set("Authorization", scheme+" sb_api_session")
		req = req.WithContext(context.WithValue(req.Context(), middleware.ClaimsKey, &auth.Claims{UserID: 1}))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s: %d %s", scheme, w.Code, w.Body)
		}
	}
}
