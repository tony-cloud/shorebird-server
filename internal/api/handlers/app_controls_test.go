package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func (f *apiFixture) appRequest(t *testing.T, method, path, token, body string, want int) map[string]any {
	t.Helper()
	status, raw := f.request(t, method, path, token, "application/json", body)
	if status != want {
		t.Fatalf("%s %s got %d, want %d: %s", method, path, status, want, raw)
	}
	if want == 204 {
		if len(raw) != 0 {
			t.Fatalf("unexpected response body: %s", raw)
		}
		return nil
	}
	var result map[string]any
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestAppArchive(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	path := "/api/v1/apps/" + f.app.ID.String()
	channel, err := f.db.CreateChannel(ctx, f.app.ID, "stable")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.CreatePatchArtifact(ctx, f.patch.ID, "aarch64", "ios", "hash", "patch", 1, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.objects.UploadObject(ctx, "patch", strings.NewReader("x"), 1, "application/octet-stream", false); err != nil {
		t.Fatal(err)
	}
	if err := f.db.PromotePatch(ctx, f.patch.ID, channel.ID); err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		request := fmt.Sprintf(`{"app_id":"%s","release_version":"1.0.0+1","platform":"ios","arch":"aarch64","channel":"stable"}`, f.app.ID)
		result := f.appRequest(t, "POST", "/api/v1/patches/check", "", request, 200)
		if result["patch_available"] != want || result["remove_patch"] != nil || len(result["rolled_back_patch_numbers"].([]any)) != 0 {
			t.Fatalf("patch check: %v", result)
		}
	}
	check(true)
	for _, action := range []string{"archive", "unarchive"} {
		f.appRequest(t, "POST", path+"/"+action, "", "", 401)
		f.appRequest(t, "POST", path+"/"+action, f.reader, "", 403)
		f.appRequest(t, "POST", path+"/"+action, f.outsider, "", 403)
		if missing := f.appRequest(t, "POST", "/api/v1/apps/"+uuid.NewString()+"/"+action, f.owner, "", 404); missing["code"] != "app_not_found" {
			t.Fatalf("missing app: %v", missing)
		}
	}
	f.appRequest(t, "POST", path+"/archive", f.owner, "", 204)
	app := f.appRequest(t, "GET", path, f.reader, "", 200)
	stamp, ok := app["archived_at"].(string)
	if _, err := time.Parse(time.RFC3339Nano, stamp); !ok || err != nil {
		t.Fatalf("missing archived_at: %v", app)
	}
	f.appRequest(t, "POST", path+"/archive", f.owner, "", 204)
	repeated := f.appRequest(t, "GET", path, f.owner, "", 200)
	if repeated["archived_at"] != stamp || app["updated_at"] != repeated["updated_at"] {
		t.Fatalf("repeated archive changed timestamps: %v", repeated)
	}
	if apps := f.appRequest(t, "GET", "/api/v1/apps", f.owner, "", 200)["apps"].([]any); len(apps) != 0 {
		t.Fatalf("archived apps in default list: %v", apps)
	}
	if apps := f.appRequest(t, "GET", "/api/v1/apps?includeArchived=true", f.owner, "", 200)["apps"].([]any); len(apps) != 1 || apps[0].(map[string]any)["archived_at"] != stamp {
		t.Fatalf("missing archived app: %v", apps)
	}
	for _, action := range []string{"/releases", "/patches", fmt.Sprintf("/releases/%d/patches", f.release.ID), fmt.Sprintf("/patches/%d/artifacts", f.patch.ID)} {
		if result := f.appRequest(t, "POST", path+action, f.owner, "{}", 403); result["code"] != "app_archived" {
			t.Fatalf("archived publication: %v", result)
		}
	}
	check(false)
	if _, err := f.db.SetPatchRolledBack(ctx, f.release.ID, f.patch.Number, true); err != nil {
		t.Fatal(err)
	}
	installed := fmt.Sprintf(`{"app_id":"%s","release_version":"1.0.0+1","platform":"ios","arch":"aarch64","current_patch_number":1}`, f.app.ID)
	resp := f.appRequest(t, "POST", "/api/v1/patches/check", "", installed, 200)
	if resp["remove_patch"] != nil || len(resp["rolled_back_patch_numbers"].([]any)) != 0 {
		t.Fatalf("archived app requested removal: %v", resp)
	}
	if _, err := f.db.SetPatchRolledBack(ctx, f.release.ID, f.patch.Number, false); err != nil {
		t.Fatal(err)
	}
	f.appRequest(t, "POST", path+"/unarchive", f.owner, "", 204)
	f.appRequest(t, "POST", path+"/unarchive", f.owner, "", 204)
	if app := f.appRequest(t, "GET", path, f.owner, "", 200); app["archived_at"] != nil {
		t.Fatalf("unarchived app: %v", app)
	}
	check(true)
}

func TestAppArchiveV2(t *testing.T) {
	f := setupV2(t, newAPIFixture(t))
	path := "/api/v1/apps/" + f.app.ID.String()
	f.appRequest(t, "POST", path+"/archive", f.owner, "", 204)
	body, err := json.Marshal(f.checkBody("0", nil))
	if err != nil {
		t.Fatal(err)
	}
	result := f.appRequest(t, "POST", "/api/v1/patches/check", "", string(body), 403)
	if result["code"] != "app_archived" || result["selection"] != nil {
		t.Fatalf("archived app returned %v", result)
	}
	f.appRequest(t, "POST", path+"/unarchive", f.owner, "", 204)
	f.check(t, f.checkBody("0", nil), 200)
}

func TestAppArchiveV3(t *testing.T) {
	f := newServiceFixture(t, newAPIFixture(t), true)
	patch := f.patch(t, "A", "0")
	patchPath := f.path + "/patches/" + patch.pid
	f.call(t, "POST", f.appPath+"/archive", f.owner, nil, 204)
	if result := f.check(t, 403); result["code"] != "app_archived" {
		t.Fatalf("archived device received %v", result)
	}
	f.call(t, "POST", patchPath+"/rollback", f.owner, f.mut(obj{"action": "rollback"}), 200)
	rollforward := f.mut(obj{"action": "rollforward"})
	if result := f.call(t, "POST", patchPath+"/rollforward", f.owner, rollforward, 403); result["code"] != "app_archived" {
		t.Fatalf("archived rollforward: %v", result)
	}
	activation := func(status string) obj {
		return f.mut(obj{"platform": f.target["platform"], "arches": []any{f.target["arch"]}, "status": status})
	}
	f.call(t, "PATCH", f.path, f.owner, activation("inactive"), 200)
	activate := activation("active")
	if result := f.call(t, "PATCH", f.path, f.owner, activate, 403); result["code"] != "app_archived" {
		t.Fatalf("archived activation: %v", result)
	}
	f.call(t, "POST", f.appPath+"/unarchive", f.owner, nil, 204)
	f.call(t, "PATCH", f.path, f.owner, activate, 200)
	f.call(t, "POST", patchPath+"/rollforward", f.owner, rollforward, 200)
	f.check(t, 200)
}

func TestReleaseProduction(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	path := fmt.Sprintf("/api/v1/apps/%s/releases/%d/production", f.app.ID, f.release.ID)
	body := `{"setting":"production"}`
	f.appRequest(t, "GET", path, "", "", 401)
	f.appRequest(t, "GET", path, f.outsider, "", 403)
	f.appRequest(t, "PUT", path+"/ios", f.reader, body, 403)
	if result := f.appRequest(t, "GET", path, f.reader, "", 200); len(result) != 0 {
		t.Fatalf("unexpected production platforms: %v", result)
	}
	f.appRequest(t, "PUT", path+"/ios", f.owner, body, 404)
	f.appRequest(t, "PUT", path+"/windows", f.owner, body, 400)
	for _, bad := range []string{"{}", `{"setting":"not-production"}`, body + "{}"} {
		f.appRequest(t, "PUT", path+"/ios", f.owner, bad, 400)
	}
	other, err := f.db.CreateApp(ctx, f.app.OrganizationID, "Other")
	if err != nil {
		t.Fatal(err)
	}
	wrong := strings.Replace(path, f.app.ID.String(), other.ID.String(), 1)
	f.appRequest(t, "PUT", wrong+"/ios", f.owner, body, 400)
	for _, platform := range []string{"android", "macos"} {
		if err := f.db.UpdateReleasePlatformStatus(ctx, f.release.ID, platform, "active", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.db.CreateReleaseArtifact(ctx, f.release.ID, "aarch64", "ios", "hash", "artifact", 1, false, nil); err != nil {
		t.Fatal(err)
	}
	for _, setting := range []string{"production", "production", "not_production", "automatic"} {
		data := fmt.Sprintf(`{"setting":%q}`, setting)
		result := f.appRequest(t, "PUT", path+"/ios", f.owner, data, 200)
		byPlatform := f.appRequest(t, "GET", path, f.reader, "", 200)
		wantSource := any(nil)
		if setting == "production" {
			wantSource = "user"
		}
		ios := byPlatform["ios"].(map[string]any)
		android := byPlatform["android"].(map[string]any)
		if len(byPlatform) != 2 || android["setting"] != "automatic" || android["source"] != nil ||
			result["setting"] != setting || result["source"] != wantSource || ios["setting"] != setting || ios["source"] != wantSource {
			t.Fatalf("%s saved as %v read as %v", setting, result, byPlatform)
		}
	}
}

func TestAppControlsRenameAndList(t *testing.T) {
	f := newAPIFixture(t)
	ctx := t.Context()
	path := "/api/v1/apps/" + f.app.ID.String()
	f.appRequest(t, "PATCH", path, f.reader, `{"name":"New"}`, 403)
	f.appRequest(t, "PATCH", path, f.outsider, `{"name":"New"}`, 403)
	f.appRequest(t, "PATCH", path, f.owner, `{"name":""}`, 400)
	f.appRequest(t, "PATCH", path, f.owner, `{"name":"`+strings.Repeat("字", 257)+`"}`, 400)
	f.appRequest(t, "PATCH", path, f.owner, `{"name":"New","crash_reporting_enabled":true}`, 400)
	f.appRequest(t, "PATCH", path, f.owner, `{"name":"Beta"}`, 204)
	if _, err := f.db.CreateApp(ctx, f.app.OrganizationID, "Alpha"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.CreateReleaseArtifact(ctx, f.release.ID, "aarch64", "ios", "hash", "artifact", 1, false, nil); err != nil {
		t.Fatal(err)
	}
	app := f.appRequest(t, "GET", path, f.reader, "", 200)
	if app["display_name"] != "Beta" || app["crash_reporting_enabled"] != false || fmt.Sprint(app["platforms"]) != "[ios]" {
		t.Fatalf("renamed app metadata: %v", app)
	}
	page := f.appRequest(t, "GET", "/api/v1/apps?per_page=1", f.reader, "", 200)
	cursor, ok := page["next_cursor"].(string)
	if !ok || page["total_count"] != nil || page["apps"].([]any)[0].(map[string]any)["display_name"] != "Alpha" {
		t.Fatalf("first page: %v", page)
	}
	page = f.appRequest(t, "GET", "/api/v1/apps?per_page=1&cursor="+url.QueryEscape(cursor), f.reader, "", 200)
	if page["next_cursor"] != nil || page["apps"].([]any)[0].(map[string]any)["display_name"] != "Beta" {
		t.Fatalf("second page: %v", page)
	}
	orgPath := fmt.Sprintf("/api/v1/organizations/%d/apps", f.app.OrganizationID)
	page = f.appRequest(t, "GET", orgPath+"?per_page=1&q=aLp&sort=name", f.reader, "", 200)
	if page["total_count"] != float64(1) || fmt.Sprint(page["platforms"]) != "[ios]" || page["apps"].([]any)[0].(map[string]any)["display_name"] != "Alpha" {
		t.Fatalf("filtered organization list: %v", page)
	}
	page = f.appRequest(t, "GET", orgPath+"?platform=ios", f.reader, "", 200)
	if len(page["apps"].([]any)) != 1 || page["apps"].([]any)[0].(map[string]any)["display_name"] != "Beta" {
		t.Fatalf("platform filter: %v", page)
	}
	for _, query := range []string{"?sort=unknown", "?direction=sideways", "?platform=unknown", "?cursor=bad"} {
		f.appRequest(t, "GET", orgPath+query, f.reader, "", 400)
	}
}
