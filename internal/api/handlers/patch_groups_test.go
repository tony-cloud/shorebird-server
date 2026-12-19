package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
	"github.com/shorebird-server/internal/storage"
)

func TestPatchGroupHTTP(t *testing.T) {
	f := newAPIFixture(t)
	app := "/api/v1/apps/" + f.app.ID.String()
	call := func(method, path, token, body string, want int) []byte {
		t.Helper()
		status, data := f.request(t, method, app+path, token, "application/json", body)
		if status != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, status, want, data)
		}
		return data
	}
	group := "/patch-groups/beta"
	call("GET", group, f.outsider, "", 403)
	call("GET", group, f.reader, "", 404)
	call("POST", group+"/releases", f.reader, `{"release_ids":[1]}`, 403)
	call("POST", group+"/releases", f.owner, `{}`, 400)
	call("POST", "/patch-groups/bad%2Fname/releases", f.owner, `{"release_ids":[1]}`, 400)
	call("POST", "/releases", f.owner, `{"version":"v2","flutter_revision":"rev","patch_groups":["bad/group"]}`, 400)
	var created models.CreateReleaseResponse
	data := call("POST", "/releases", f.owner, `{"version":"v2","flutter_revision":"rev","patch_groups":["beta","alpha","alpha"]}`, 201)
	if err := json.Unmarshal(data, &created); err != nil || !slices.Equal(created.Release.PatchGroups, []string{"alpha", "beta"}) {
		t.Fatalf("creation: %s, %v", data, err)
	}
	release := fmt.Sprintf("/releases/%d", created.Release.ID)
	call("PATCH", release, f.owner, `{"notes":"ready","patch_groups":["gamma"]}`, 204)
	call("PATCH", release, f.owner, `{"patch_groups":[]}`, 204)
	call("PATCH", release, f.owner, `{"notes":"replaced","platform":"ios","status":"active","patch_groups":["d","e","f","g","h","i","j","k"]}`, 409)
	for _, path := range []string{release, "/releases", group} {
		data := call("GET", path, f.reader, "", 200)
		if !bytes.Contains(data, []byte(`"patch_groups":["alpha","beta","gamma"]`)) || !bytes.Contains(data, []byte(`"notes":"ready"`)) || bytes.Contains(data, []byte(`"ios":"active"`)) {
			t.Fatalf("non-atomic release update: %s", data)
		}
	}
	var page struct {
		Groups []patchGroupResponse `json:"patch_groups"`
		Cursor string               `json:"next_cursor"`
	}
	data = call("GET", "/patch-groups?per_page=1", f.reader, "", 200)
	if err := json.Unmarshal(data, &page); err != nil || page.Cursor == "" || len(page.Groups) != 1 || page.Groups[0].Name != "gamma" {
		t.Fatalf("first page: %s, %v", data, err)
	}
	data = call("GET", "/patch-groups?cursor="+page.Cursor, f.reader, "", 200)
	if bytes.Contains(data, []byte(`"next_cursor"`)) || bytes.Contains(data, []byte(`"name":"gamma"`)) || !bytes.Contains(data, []byte(`"name":"alpha"`)) {
		t.Fatalf("last page: %s", data)
	}
	call("GET", "/patch-groups?cursor=invalid", f.reader, "", 400)
	data = call("POST", group+"/releases", f.owner, fmt.Sprintf(`{"release_ids":[%d],"release_versions":["v2","1.0.0+1"]}`, f.release.ID), 200)
	var response struct {
		Group patchGroupResponse `json:"patch_group"`
	}
	if err := json.Unmarshal(data, &response); err != nil || len(response.Group.Releases) != 2 {
		t.Fatalf("members: %s, %v", data, err)
	}
	call("DELETE", group+release, f.owner, "", 204)
	call("DELETE", group+release, f.owner, "", 404)
	call("POST", group+"/promote", f.owner, `{"channel":"stable"}`, 409)
	call("POST", group+"/promote", f.owner, `{"channel":"stable","platforms":[]}`, 400)
	call("POST", group+"/promote", f.owner, `{"channel":"stable","rollout_percentage":0.001}`, 400)
	call("PUT", group+"/rollout", f.owner, `{}`, 400)
	call("POST", group+"/rollback", f.owner, `{"platforms":["wrong"]}`, 400)
	call("PATCH", fmt.Sprintf("/releases/%d", f.release.ID), f.owner, `{"platform":"ios","status":"active"}`, 204)
	ctx := t.Context()
	register := func(p *db.PatchRow, platform string, upload bool) {
		t.Helper()
		key := storage.GeneratePatchStorageKey(f.app.ID.String(), p.ReleaseID, p.Number, platform, "aarch64", "dlc.vmcode")
		payload := []byte(key)
		size := int64(len(payload))
		hash := fmt.Sprintf("%x", sha256.Sum256(payload))
		if _, err := f.db.CreatePatchArtifact(ctx, p.ID, "aarch64", platform, hash, key, size, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		if upload {
			if err := f.objects.UploadObject(ctx, key, bytes.NewReader(payload), size, "application/octet-stream", false); err != nil {
				t.Fatal(err)
			}
		}
	}
	pending, err := f.db.CreatePatch(ctx, f.release.ID, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	register(pending, "ios", false)
	data = call("POST", group+"/promote", f.owner, `{"channel":"stable"}`, 409)
	if !bytes.Contains(data, []byte(`"code":"patch_group_release_unpatched"`)) {
		t.Fatalf("an upload grant alone is not a completed patch: %s", data)
	}
	register(f.patch, "ios", true)
	for _, tc := range []struct{ method, action, body, field string }{
		{"POST", "promote", `{"channel":"stable","rollout_percentage":0.01}`, `"channel":"stable"`},
		{"PUT", "rollout", `{"rollout_percentage":25.01}`, `"rollout_basis_points":2501`},
		{"POST", "rollback", "", `"is_rolled_back":true`},
		{"POST", "rollforward", `{"platforms":["ios"]}`, `"is_rolled_back":false`},
	} {
		call(tc.method, group+"/"+tc.action, f.reader, tc.body, 403)
		data := call(tc.method, group+"/"+tc.action, f.owner, tc.body, 200)
		var result db.PatchGroupResult
		if err := json.Unmarshal(data, &result); err != nil || !bytes.Contains(data, []byte(tc.field)) || !slices.Equal(result.PatchIDs, []int{f.patch.ID}) || !slices.Equal(result.ReleaseVersions, []string{f.release.Version}) {
			t.Fatalf("%s: %s, %v", tc.action, data, err)
		}
	}
	// Legacy clients register all platforms under one ID before promotion.
	shared, err := f.db.CreatePatch(ctx, f.release.ID, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	register(shared, "ios", true)
	register(shared, "android", true)
	call("PATCH", fmt.Sprintf("/releases/%d", f.release.ID), f.owner, `{"platform":"android","status":"active"}`, 204)
	call("POST", group+"/promote", f.owner, `{"channel":"preview","platforms":["ios"]}`, 409)
	if _, err := f.db.GetChannelByAppIDAndName(ctx, f.app.ID, "preview"); !db.NoRow(err) {
		t.Fatalf("failed promotion created a channel: %v", err)
	}
	data = call("POST", group+"/promote", f.owner, `{"channel":"preview"}`, 200)
	if !bytes.Contains(data, []byte(fmt.Sprintf(`"patch_ids":[%d]`, shared.ID))) {
		t.Fatalf("a shared ID must be promoted once: %s", data)
	}
	oldVersion := "3.22.3"
	legacy, err := f.db.CreateRelease(ctx, f.app.ID, "old", "old-rev", &oldVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	call("PATCH", fmt.Sprintf("/releases/%d", legacy.ID), f.owner, `{"platform":"ios","status":"active","patch_groups":["beta"]}`, 204)
	legacyPatch, err := f.db.CreatePatch(ctx, legacy.ID, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	register(legacyPatch, "ios", true)
	preview, err := f.db.GetChannelByAppIDAndName(ctx, f.app.ID, "preview")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.PromotePatch(ctx, legacyPatch.ID, preview.ID); err != nil {
		t.Fatal(err)
	}
	data = call("POST", group+"/rollback", f.owner, "", 422)
	if !bytes.Contains(data, []byte(`"code":"patch_rollback_unsupported"`)) {
		t.Fatalf("unsupported rollback: %s", data)
	}
}
