package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/shorebird-server/internal/models"
)

func TestAccountProfileAndBilling(t *testing.T) {
	f := newAPIFixture(t)
	const me = "/api/v1/users/me"
	name := strings.Repeat("雪", 256)
	for _, tc := range []struct {
		method, path, payload string
		status                int
		code                  string
	}{
		{"PATCH", me, fmt.Sprintf(`{"display_name":%q}`, name), 204, ""},
		{"PATCH", me, `{"remove_overage_spend_cap":false}`, 204, ""},
		{"PATCH", me, `{}`, 204, ""},
		{"PATCH", me, `{"display_name":null}`, 400, "user_update_error"},
		{"PATCH", me, `{"display_name":7}`, 400, "user_update_error"},
		{"PATCH", me, `{"display_name":"changed"}{}`, 400, "user_update_error"},
		{"PATCH", me, `{"display_name":"changed","is_admin":true}`, 400, "user_update_error"},
		{"PATCH", me, fmt.Sprintf(`{"display_name":%q}`, name+"a"), 400, "user_update_display_name_invalid"},
		{"PATCH", me, `{"display_name":"changed","patch_overage_enabled":true}`, 501, "billing_unavailable"},
		{"PATCH", me, `{"app_overage_enabled":false}`, 501, "billing_unavailable"},
		{"PATCH", me, `{"overage_spend_cap_cents":0}`, 501, "billing_unavailable"},
		{"PATCH", me, `{"remove_overage_spend_cap":true}`, 501, "billing_unavailable"},
		{"PATCH", me, `{"patch_overage_limit":1}`, 501, "billing_unavailable"},
		{"GET", "/api/v1/plan", "", 501, "billing_unavailable"},
		{"POST", me + "/billing/portal", `{"return_url":"https://example.test/"}`, 501, "billing_unavailable"},
	} {
		status, body := f.request(t, tc.method, tc.path, f.owner, "application/json", tc.payload)
		if status != tc.status || status == 204 && len(body) != 0 {
			t.Fatalf("%s %s: got %d %s, want %d", tc.method, tc.path, status, body, tc.status)
		}
		var failure struct{ Code, Message string }
		if tc.code != "" && (json.Unmarshal(body, &failure) != nil || failure.Code != tc.code || failure.Message == "") {
			t.Fatalf("%s %s: want error %q, got %s", tc.method, tc.path, tc.code, body)
		}
	}
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/v1/plan"}, {"PATCH", me}, {"POST", me + "/billing/portal"},
	} {
		if status, body := f.request(t, tc.method, tc.path, "", "", ""); status != 401 {
			t.Fatalf("anonymous %s %s: %d %s", tc.method, tc.path, status, body)
		}
	}
	status, body := f.request(t, "GET", me, f.owner, "", "")
	var profile map[string]any
	if status != 200 || json.Unmarshal(body, &profile) != nil || profile["display_name"] != name ||
		profile["has_active_subscription"] != false || profile["is_admin"] != false || profile["jwt_issuer"] == nil {
		t.Fatalf("unexpected profile: %d %s", status, body)
	}
	reader, err := f.db.GetUserByEmail(context.Background(), "reader@example.test")
	if err != nil || reader.Name != "reader@example.test" {
		t.Fatalf("another account changed: %v", err)
	}
}

func TestAccountRequiresPasswordChange(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	const email = "bootstrap@example.test"
	if _, err := f.db.EnsureDefaultAdmin(ctx, email, "Bootstrap", "unused"); err != nil {
		t.Fatal(err)
	}
	user, err := f.db.GetUserByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.auth.GenerateToken(user.ID, email)
	if err != nil {
		t.Fatal(err)
	}
	if status, body := f.request(t, "PATCH", "/api/v1/users/me", token, "application/json", `{"display_name":"changed"}`); status != 403 {
		t.Fatalf("update during password reset: %d %s", status, body)
	}
	status, body := f.request(t, "GET", "/api/v1/users/me", token, "", "")
	var profile map[string]any
	if status != 200 || json.Unmarshal(body, &profile) != nil || profile["display_name"] != "Bootstrap" || profile["must_change_password"] != true {
		t.Fatalf("profile during password reset: %d %s", status, body)
	}
}

func TestOrganizationAppsAndIdentity(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	orgID := f.app.OrganizationID
	org := fmt.Sprintf("/api/v1/organizations/%d", orgID)
	other, err := f.db.CreateOrganization(ctx, "Other", "team")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.AddUserToOrganization(ctx, f.ownerID, other, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.CreateApp(ctx, other, "Other app"); err != nil {
		t.Fatal(err)
	}
	archived, err := f.db.CreateApp(ctx, orgID, "Archived")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetAppArchived(ctx, archived.ID, orgID, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, token string
		status      int
	}{
		{org + "/apps", "", 401}, {org + "/apps", f.outsider, 403},
		{org + "/users", f.reader, 403}, {"/api/v1/organizations/bad/apps", f.owner, 400},
		{org + "/apps", f.owner, 200}, {org + "/apps", f.reader, 200},
	} {
		status, body := f.request(t, "GET", tc.path, tc.token, "", "")
		if status != tc.status {
			t.Fatalf("%s: got %d %s, want %d", tc.path, status, body, tc.status)
		}
		if status == 200 {
			var list struct{ Apps []models.AppMetadata }
			if json.Unmarshal(body, &list) != nil || len(list.Apps) != 1 || list.Apps[0].AppID != f.app.ID.String() || list.Apps[0].OrganizationID != orgID {
				t.Fatalf("unexpected visible apps: %s", body)
			}
		}
	}
	status, body := f.request(t, "GET", org+"/apps?includeArchived=true&per_page=1&sort=name", f.reader, "", "")
	var page struct {
		Apps  []models.AppMetadata
		Total int    `json:"total_count"`
		Next  string `json:"next_cursor"`
	}
	if status != 200 || json.Unmarshal(body, &page) != nil || len(page.Apps) != 1 ||
		page.Apps[0].AppID != archived.ID.String() || page.Apps[0].ArchivedAt == nil || page.Total != 2 || page.Next == "" {
		t.Fatalf("first page: %d %s", status, body)
	}
	status, body = f.request(t, "GET", org+"/apps?includeArchived=true&per_page=1&sort=name&cursor="+url.QueryEscape(page.Next), f.reader, "", "")
	page.Next = ""
	if status != 200 || json.Unmarshal(body, &page) != nil || len(page.Apps) != 1 || page.Apps[0].AppID != f.app.ID.String() || page.Next != "" {
		t.Fatalf("second page: %d %s", status, body)
	}
	status, body = f.request(t, "GET", "/api/v1/organizations", f.reader, "", "")
	var memberships struct {
		Organizations []models.OrganizationMembership
	}
	if status != 200 || json.Unmarshal(body, &memberships) != nil || len(memberships.Organizations) != 1 ||
		memberships.Organizations[0].Role != "viewer" || memberships.Organizations[0].Organization.ID != orgID {
		t.Fatalf("membership: %d %s", status, body)
	}
	status, body = f.request(t, "GET", org+"/users", f.owner, "", "")
	var users struct {
		Users []struct {
			ID                int
			Email, Name, Role string
			User              struct {
				ID          int
				Email       string
				DisplayName string `json:"display_name"`
			}
		}
	}
	if status != 200 || json.Unmarshal(body, &users) != nil || len(users.Users) != 2 {
		t.Fatalf("members: %d %s", status, body)
	}
	for _, u := range users.Users {
		if u.ID == 0 || u.Email == "" || u.Name == "" || u.ID != u.User.ID || u.Email != u.User.Email || u.Name != u.User.DisplayName ||
			u.Role != map[string]string{"owner@example.test": "admin", "reader@example.test": "viewer"}[u.Email] {
			t.Fatalf("inconsistent user identity: %s", body)
		}
	}
}

func TestPagedList(t *testing.T) {
	for _, tc := range []struct {
		query string
		count int
		code  string
	}{
		{"", 101, ""}, {"per_page=-1", 30, ""}, {"per_page=123", 100, ""},
		{"page=4", 11, ""}, {"page=9223372036854775807", 0, ""},
		{"cursor=invalid", 0, "invalid_cursor"}, {"page=2&cursor=MQ", 0, "invalid_page"},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/?"+tc.query, nil)
		page, ok := pagedList(w, r, "items", make([]int, 101))
		if tc.code != "" {
			if ok || w.Code != 400 || !strings.Contains(w.Body.String(), tc.code) {
				t.Errorf("%s: %d %s", tc.query, w.Code, w.Body)
			}
			continue
		}
		if !ok || len(page["items"].([]int)) != tc.count || (page["total_count"] != nil) != (tc.query != "") {
			t.Errorf("%s: unexpected page %v", tc.query, page)
		}
	}
}

func TestAccountNotificationPreferences(t *testing.T) {
	f := newAPIFixture(t)
	const path = "/api/v1/users/me/notification_preferences"
	get := func(token string, want bool) {
		t.Helper()
		status, body := f.request(t, "GET", path, token, "", "")
		var response struct{ Preferences map[string]any }
		if status != 200 || json.Unmarshal(body, &response) != nil || response.Preferences["are_email_notifications_enabled"] != want {
			t.Fatalf("preferences: got %d %s, want %v", status, body, want)
		}
	}
	get(f.owner, true)
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"are_email_notifications_enabled":false}`, 204},
		{`{"are_email_notifications_enabled":null}`, 204},
		{`{}`, 204},
		{`{"are_email_notifications_enabled":"true"}`, 400},
		{`{"are_email_notifications_enabled":true,"user_id":1}`, 400},
		{`null`, 400},
	} {
		status, body := f.request(t, "PATCH", path, f.owner, "application/json", tc.body)
		if status != tc.status {
			t.Fatalf("patch %s: %d %s", tc.body, status, body)
		}
		get(f.owner, false)
		get(f.reader, true)
	}
	if status, body := f.request(t, "PATCH", path, f.owner, "application/json", `{"are_email_notifications_enabled":true}`); status != 204 {
		t.Fatalf("enable notifications: %d %s", status, body)
	}
	get(f.owner, true)
}

func TestOrganizationRename(t *testing.T) {
	f := newAPIFixture(t)
	path := fmt.Sprintf("/api/v1/organizations/%d", f.app.OrganizationID)
	const rename = `{"name":"New team"}`
	for _, tc := range []struct {
		token, payload string
		status         int
	}{
		{"", rename, 401}, {f.outsider, rename, 404}, {f.reader, rename, 403},
		{f.owner, `{"name":"  "}`, 400}, {f.owner, `{"name":42}`, 400}, {f.owner, rename, 204},
	} {
		status, body := f.request(t, "PATCH", path, tc.token, "application/json", tc.payload)
		if status != tc.status {
			t.Fatalf("rename: %d %s, want %d", status, body, tc.status)
		}
		orgs, err := f.db.GetOrganizationsByUserID(context.Background(), f.ownerID)
		if err != nil || len(orgs) != 1 {
			t.Fatalf("membership: %v %v", orgs, err)
		}
		want := "test"
		if status == 204 {
			want = "New team"
		}
		if orgs[0].OrgName != want || orgs[0].UpdatedAt.Before(orgs[0].CreatedAt.Time) {
			t.Fatalf("unexpected organization: %+v", orgs[0])
		}
	}
}
