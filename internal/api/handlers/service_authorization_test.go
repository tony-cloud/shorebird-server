package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/shorebird-server/internal/db"
)

type serviceCredential struct {
	id          int64
	path, token string
}

// The creator is a global administrator so any inherited privileges are visible.
func (f *apiFixture) serviceCreator(t *testing.T) string {
	t.Helper()
	if err := f.db.SetUserAdmin(t.Context(), f.ownerID, true); err != nil {
		t.Fatal(err)
	}
	login := f.appRequest(t, "POST", "/auth/token", "", `{"email":"owner@example.test","password":"test-password"}`, 200)
	return login["token"].(string)
}

func (f *apiFixture) issueServiceCredential(t *testing.T, creator, role string) serviceCredential {
	t.Helper()
	base := fmt.Sprintf("/api/v1/organizations/%d/service-accounts", f.app.OrganizationID)
	account := f.appRequest(t, "POST", base, creator, fmt.Sprintf(`{"name":"%s","role":"%s"}`, role, role), 201)
	id := int64(account["id"].(float64))
	path := base + "/" + strconv.FormatInt(id, 10)
	key := f.appRequest(t, "POST", path+"/keys", creator, `{"name":"publish"}`, 201)
	return serviceCredential{id, path, key["api_key"].(string)}
}

func TestServiceAccountAuthorization(t *testing.T) {
	f := newAPIFixture(t)
	ctx := t.Context()
	creator := f.serviceCreator(t)
	org := fmt.Sprintf("/api/v1/organizations/%d", f.app.OrganizationID)
	app := "/api/v1/apps/" + f.app.ID.String()
	otherOrg, err := f.db.CreateOrganization(ctx, "Other", "team")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.AddUserToOrganization(ctx, f.ownerID, otherOrg, "admin"); err != nil {
		t.Fatal(err)
	}
	other, err := f.db.CreateApp(ctx, otherOrg, "Other")
	if err != nil {
		t.Fatal(err)
	}
	foreign := "/api/v1/apps/" + other.ID.String()
	f.appRequest(t, "GET", foreign, creator, "", 200)

	viewer := f.issueServiceCredential(t, creator, "viewer")
	developer := f.issueServiceCredential(t, creator, "developer")
	manager := f.issueServiceCredential(t, creator, "appManager")
	auditor := f.issueServiceCredential(t, creator, "auditor")
	for role, credential := range map[string]serviceCredential{"viewer": viewer, "developer": developer, "appManager": manager} {
		t.Run(role, func(t *testing.T) {
			token := credential.token
			memberships := f.appRequest(t, "GET", "/api/v1/organizations", token, "", 200)["organizations"].([]any)
			if len(memberships) != 1 || memberships[0].(map[string]any)["role"] != role ||
				memberships[0].(map[string]any)["organization"].(map[string]any)["id"] != float64(f.app.OrganizationID) {
				t.Fatalf("incorrect service membership %v", memberships)
			}
			for _, path := range []string{"/api/v1/apps", org + "/apps"} {
				apps := f.appRequest(t, "GET", path, token, "", 200)["apps"].([]any)
				if len(apps) != 1 || apps[0].(map[string]any)["app_id"] != f.app.ID.String() {
					t.Fatalf("incorrect app list %v", apps)
				}
			}
			f.appRequest(t, "GET", app, token, "", 200)
			f.appRequest(t, "GET", app+"/releases", token, "", 200)
			f.appRequest(t, "GET", fmt.Sprintf("/api/v1/organizations/%d/apps", otherOrg), token, "", 403)
			f.appRequest(t, "GET", foreign, token, "", 403)
			f.appRequest(t, "POST", foreign+"/releases", token, "{}", 403)
			f.appRequest(t, "PATCH", foreign, token, `{"name":"Other"}`, 403)
			f.appRequest(t, "DELETE", foreign, token, "", 403)
		})
	}
	for _, path := range []string{"/api/v1/apps", "/api/v1/organizations", org + "/apps", app, app + "/releases", "/api/v1/enterprises/1/audit-logs"} {
		f.appRequest(t, "GET", path, auditor.token, "", 403)
	}
	for _, path := range []string{"/api/v1/admin/users", "/api/v1/users/me", "/api/v1/plan", "/api/v1/enterprises", org + "/users", org + "/service-accounts", manager.path + "/keys", "/auth/api/sessions", "/auth/api/api-keys"} {
		f.appRequest(t, "GET", path, manager.token, "", 403)
	}
	f.appRequest(t, "POST", "/api/v1/organizations", manager.token, "{}", 403)
	f.appRequest(t, "POST", app+"/patches/rollback", manager.token, "{}", 403)
	f.appRequest(t, "PATCH", app+"/transfer", manager.token, fmt.Sprintf(`{"organization_id":%d}`, otherOrg), 403)
	f.appRequest(t, "POST", manager.path+"/keys", manager.token, `{"name":"another"}`, 403)

	for _, token := range []string{viewer.token, developer.token} {
		f.appRequest(t, "POST", "/api/v1/apps", token, `{"display_name":"New"}`, 403)
		f.appRequest(t, "PATCH", app, token, `{"name":"New"}`, 403)
		f.appRequest(t, "PUT", app+"/crashes/settings", token, `{"crash_reporting_enabled":true}`, 403)
		f.appRequest(t, "POST", app+"/archive", token, "", 403)
		f.appRequest(t, "DELETE", app, token, "", 403)
	}
	for _, id := range []int{0, otherOrg} {
		f.appRequest(t, "POST", "/api/v1/apps", manager.token, fmt.Sprintf(`{"display_name":"New","organization_id":%d}`, id), 403)
	}
	created := f.appRequest(t, "POST", "/api/v1/apps", manager.token, `{"display_name":"New"}`, 201)
	newPath := "/api/v1/apps/" + created["id"].(string)
	if got := f.appRequest(t, "GET", newPath, viewer.token, "", 200)["organization_id"]; got != float64(f.app.OrganizationID) {
		t.Fatalf("app created in organization %v", got)
	}
	f.appRequest(t, "PATCH", newPath, manager.token, `{"name":"Renamed"}`, 204)
	f.appRequest(t, "PUT", newPath+"/crashes/settings", manager.token, `{"crash_reporting_enabled":true}`, 204)
	f.appRequest(t, "DELETE", newPath, manager.token, "", 204)

	const release = `{"version":"ci","flutter_revision":"test"}`
	const run = `{"run_id":"ci","command":"release","platform":"ios","outcome":"succeeded","dry_run":false,"started_at":"2025-01-02T00:00:00Z","duration_ms":8}`
	f.appRequest(t, "GET", app+"/signing-key", viewer.token, "", 403)
	for _, path := range []string{"/releases", "/patches", "/channels", "/runs", "/patch-groups/test/releases", "/patches/1/symbols", "/patches/1/assets/uploads"} {
		f.appRequest(t, "POST", app+path, viewer.token, "{}", 403)
	}
	f.appRequest(t, "POST", app+"/archive", manager.token, "", 204)
	for _, path := range []string{"/releases", "/patches", "/runs"} {
		if got := f.appRequest(t, "POST", app+path, developer.token, "{}", 403)["code"]; got != "app_archived" {
			t.Fatalf("missing archive guard for %s, got %v", path, got)
		}
	}
	f.appRequest(t, "POST", app+"/unarchive", manager.token, "", 204)
	result := f.appRequest(t, "POST", app+"/releases", developer.token, release, 201)
	rid := result["release"].(map[string]any)["id"]
	f.appRequest(t, "POST", app+"/patches", developer.token, fmt.Sprintf(`{"release_id":%.0f,"platform":"ios"}`, rid), 201)
	f.appRequest(t, "POST", app+"/channels", developer.token, `{"channel":"beta"}`, 201)
	f.appRequest(t, "POST", app+"/runs", developer.token, run, 201)
	history := f.appRequest(t, "GET", app+"/runs", viewer.token, "", 200)["runs"].([]any)
	if len(history) != 1 || history[0].(map[string]any)["run_id"] != "ci" {
		t.Fatalf("missing build run %v", history)
	}
	raw, err := sql.Open("sqlite", f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var actor sql.NullInt64
	if err := raw.QueryRow("SELECT actor FROM build_runs WHERE run_id='ci'").Scan(&actor); err != nil || actor.Valid {
		t.Fatalf("service build actor %v, error %v", actor, err)
	}

	f.appRequest(t, "PATCH", developer.path, creator, `{"role":"viewer"}`, 200)
	f.appRequest(t, "GET", app, developer.token, "", 200)
	f.appRequest(t, "POST", app+"/runs", developer.token, run, 403)
	f.appRequest(t, "DELETE", developer.path, creator, "", 204)
	if status, _ := f.request(t, "GET", app, developer.token, "", ""); status != 401 {
		t.Fatalf("deleted account returned %d", status)
	}
}

type transferBeforeMutationStore struct {
	db.Store
	transfer func()
}

func (s transferBeforeMutationStore) DeleteApp(ctx context.Context, id uuid.UUID, orgID int) error {
	s.transfer()
	return s.Store.DeleteApp(ctx, id, orgID)
}

func (s transferBeforeMutationStore) UpdateAppOrganization(ctx context.Context, id uuid.UUID, sourceOrgID, destinationOrgID int) error {
	s.transfer()
	return s.Store.UpdateAppOrganization(ctx, id, sourceOrgID, destinationOrgID)
}

func TestAppTransferRejectsStaleSource(t *testing.T) {
	f := newAPIFixture(t)
	creator := f.serviceCreator(t)
	first, err := f.db.CreateOrganization(t.Context(), "First destination", "team")
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.db.CreateOrganization(t.Context(), "Second destination", "team")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/apps/" + f.app.ID.String()
	store := transferBeforeMutationStore{Store: f.db, transfer: func() {
		f.appRequest(t, "PATCH", path+"/transfer", creator, fmt.Sprintf(`{"organization_id":%d}`, first), 204)
	}}
	router := NewRouter(f.auth, store, f.objects, nil, "", PatchDeliveryConfig{})
	body := bytes.NewBufferString(fmt.Sprintf(`{"organization_id":%d}`, second))
	req := httptest.NewRequest(http.MethodPatch, path+"/transfer", body)
	req.Header.Set("Authorization", "Bearer "+creator)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != 404 || readObj(w.Body.String())["code"] != "app_not_found" {
		t.Fatalf("stale transfer returned %d %s", w.Code, w.Body)
	}
	if got := f.appRequest(t, "GET", path, creator, "", 200)["organization_id"]; got != float64(first) {
		t.Fatalf("expected app in organization %d, got %v", first, got)
	}
}

func TestServiceAccountDeleteAfterTransfer(t *testing.T) {
	f := newAPIFixture(t)
	creator := f.serviceCreator(t)
	manager := f.issueServiceCredential(t, creator, "appManager")
	other, err := f.db.CreateOrganization(t.Context(), "Other", "team")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/apps/" + f.app.ID.String()
	// Complete a human transfer after authorization but before the DELETE statement.
	store := transferBeforeMutationStore{Store: f.db, transfer: func() {
		f.appRequest(t, "PATCH", path+"/transfer", creator, fmt.Sprintf(`{"organization_id":%d}`, other), 204)
	}}
	router := NewRouter(f.auth, store, f.objects, nil, "", PatchDeliveryConfig{})
	req := httptest.NewRequest(http.MethodDelete, path, nil)
	req.Header.Set("Authorization", "Bearer "+manager.token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != 404 || readObj(w.Body.String())["code"] != "app_not_found" {
		t.Fatalf("stale delete returned %d %s", w.Code, w.Body)
	}
	if got := f.appRequest(t, "GET", path, creator, "", 200)["organization_id"]; got != float64(other) {
		t.Fatalf("expected app in new organization %d, got %v", other, got)
	}
	f.appRequest(t, "DELETE", path, manager.token, "", 403)
	f.appRequest(t, "DELETE", path, creator, "", 204)
}

func TestServiceAccountV3Authorization(t *testing.T) {
	f := newServiceFixture(t, newAPIFixture(t), true)
	creator := f.serviceCreator(t)
	viewer := f.issueServiceCredential(t, creator, "viewer")
	developer := f.issueServiceCredential(t, creator, "developer")
	manager := f.issueServiceCredential(t, creator, "appManager")
	for _, tc := range []struct {
		token    string
		packages int
	}{{viewer.token, 2}, {developer.token, 3}} {
		list := f.call(t, "GET", f.path+"/artifacts", tc.token, nil, 200)["artifacts"].([]any)
		if len(list) != tc.packages {
			t.Fatalf("got %d packages, want %d", len(list), tc.packages)
		}
	}
	authority := f.path + "/update-authority"
	f.call(t, "GET", authority, viewer.token, nil, 200)
	f.call(t, "PUT", authority, viewer.token, f.packageBody, 403)
	forged := clone(f.packageBody)
	forged["delegation"] = newSigner(t).env("update-delegation", f.delegation)
	if result := f.call(t, "PUT", authority, developer.token, forged, 409); result["code"] != "trust_unverified" {
		t.Fatalf("unexpected authority rejection %v", result["code"])
	}
	reserve := f.mut(obj{})
	path := f.path + "/patches"
	f.call(t, "POST", path, viewer.token, reserve, 403)
	stale := f.mut(obj{"expected_generation": "2"})
	if result := f.call(t, "POST", path, developer.token, stale, 409); result["code"] != "authority_conflict" {
		t.Fatalf("unexpected stale generation response %v", result["code"])
	}
	raw, err := sql.Open("sqlite", f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	seen := map[string]bool{}
	for _, tc := range []struct{ token, principal string }{
		{developer.token, "service:" + dec(developer.id)},
		{manager.token, "service:" + dec(manager.id)},
		{creator, strconv.Itoa(f.ownerID)},
	} {
		receipt := f.call(t, "POST", path, tc.token, reserve, 200)
		id := val(receipt, "patch_id")
		if id == "" || seen[id] || !same(receipt, f.call(t, "POST", path, tc.token, reserve, 200)) {
			t.Fatalf("incorrect receipt identity for %s", tc.principal)
		}
		seen[id] = true
		var count int
		if err := raw.QueryRow("SELECT COUNT(*) FROM v3_receipts WHERE request_id=? AND principal=?", reserve["request_id"], tc.principal).Scan(&count); err != nil || count != 1 {
			t.Fatalf("principal %s has %d receipts, error %v", tc.principal, count, err)
		}
	}
	f.call(t, "POST", f.appPath+"/archive", manager.token, nil, 204)
	if result := f.call(t, "POST", path, developer.token, reserve, 403); result["code"] != "app_archived" {
		t.Fatalf("archived receipt replay returned %v", result["code"])
	}
}

func TestIdentityConsoleRoutes(t *testing.T) {
	t.Chdir("../../..")
	index, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	router := NewRouter(nil, nil, nil, nil, "", PatchDeliveryConfig{})
	for _, path := range []string{"/account", "/account/api-keys", "/orgs/1/settings/service-accounts/2147483648"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), index) {
			t.Errorf("%s returned %d or unexpected console page", path, w.Code)
		}
	}
}
