package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
)

func TestLinkedPatchLifecycleHTTP(t *testing.T) {
	f := newAPIFixture(t)
	app := "/api/v1/apps/" + f.app.ID.String()
	list := fmt.Sprintf("%s/releases/%d/patches", app, f.release.ID)
	call := func(method, path, body string, want int) []byte {
		t.Helper()
		status, reply := f.request(t, method, path, f.owner, "application/json", body)
		if status != want {
			t.Fatalf("%s %s %s: got %d, want %d: %s", method, path, body, status, want, reply)
		}
		return reply
	}
	allocate := func(platform, key string, want int) db.PatchAllocationResult {
		t.Helper()
		body := fmt.Sprintf(`{"release_id":%d,"metadata":{"release_platform":%q},"link_key":%q,"git_sha":"a0f1","git_dirty":false}`, f.release.ID, platform, key)
		reply := call("POST", app+"/patches", body, want)
		var result db.PatchAllocationResult
		if err := json.Unmarshal(reply, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	allocate("ios", "   ", 400)
	ios := allocate("ios", "commit", 201)
	retry := allocate("ios", "commit", 200)
	android := allocate("android", "commit", 201)
	if ios.Link.Result != "none" || ios.Number != 2 || !ios.Created || retry.ID != ios.ID || retry.Created || retry.Link.Result != "reused" ||
		android.ID == ios.ID || android.Number != ios.Number || android.Link.Result != "linked" || !slices.Equal(android.Link.Platforms, []string{"ios"}) {
		t.Fatalf("ios=%+v retry=%+v android=%+v", ios, retry, android)
	}
	if body := call("GET", list, "", 200); bytes.Contains(body, []byte(`"channel":`)) {
		t.Fatalf("draft has channel: %s", body)
	}
	p := fmt.Sprintf("%s/%d", list, ios.ID)
	call("PATCH", p, `{"notes":"shipping"}`, 204)
	ctx := t.Context()
	ch, err := f.db.CreateChannel(ctx, f.app.ID, "stable")
	if err != nil {
		t.Fatal(err)
	}
	for platform, id := range map[string]int{"ios": ios.ID, "android": android.ID} {
		if _, err := f.db.CreatePatchArtifact(ctx, id, "aarch64", platform, platform, "patch/"+platform, 7, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.db.CreatePatchArtifact(ctx, ios.ID, "aarch64", "android", "wrong", "patch/wrong", 7, nil, nil, nil); db.PatchActionCode(err) != "patch_platform_mismatch" {
		t.Fatalf("accepted cross-platform upload: %v", err)
	}
	promote := fmt.Sprintf(`{"patch_id":%d,"channel_id":%d,"rollout_percentage":50}`, ios.ID, ch.ID)
	call("POST", app+"/patches/promote", promote, 409)
	abandoned := allocate("ios", "commit", 200)
	if abandoned.ID != ios.ID || abandoned.Created {
		t.Fatalf("abandoned registration was not reusable: %+v", abandoned)
	}
	for _, platform := range []string{"ios", "android"} {
		if err := f.objects.UploadObject(ctx, "patch/"+platform, bytes.NewBufferString("payload"), 7, "application/octet-stream", false); err != nil {
			t.Fatal(err)
		}
	}
	call("POST", app+"/patches/promote", promote, 204)
	if _, err := f.db.CreatePatchArtifact(ctx, ios.ID, "aarch64", "ios", "changed", "missing", 12, nil, nil, nil); !errors.Is(err, db.ErrPatchImmutable) {
		t.Fatalf("published unchecked artifact: %v", err)
	}
	call("PUT", p+"/rollout", `{"rollout_percentage":49.99}`, 409)
	call("PUT", p+"/rollout", `{"rollout_percentage":50.001}`, 400)
	call("PUT", p+"/rollout", `{"rollout_percentage":100,"platforms":["linux"]}`, 400)
	call("PUT", p+"/rollout", `{"rollout_percentage":100,"platforms":[]}`, 400)
	check := func(platform, client string) models.PatchCheckResponse {
		t.Helper()
		body := fmt.Sprintf(`{"app_id":%q,"release_version":%q,"platform":%q,"arch":"aarch64"`, f.app.ID.String(), f.release.Version, platform)
		if client != "" {
			body += fmt.Sprintf(`,"client_id":%q`, client)
		}
		status, data := f.request(t, "POST", "/api/v1/patches/check", "", "application/json", body+"}")
		var r models.PatchCheckResponse
		if status != 200 || json.Unmarshal(data, &r) != nil {
			t.Fatalf("check %d %s", status, data)
		}
		return r
	}
	if check("ios", "").PatchAvailable {
		t.Fatal("partial rollout without installation ID")
	}
	var included, excluded string
	for i := 0; i < 64 && (included == "" || excluded == ""); i++ {
		client := fmt.Sprint("device-", i)
		if check("ios", client).PatchAvailable {
			included = client
		} else {
			excluded = client
		}
	}
	if included == "" || excluded == "" || !check("ios", included).PatchAvailable || check("ios", excluded).PatchAvailable {
		t.Fatal("rollout cohorts were not stable")
	}
	f.registerBaseline(t, "")
	addArch := func(want int) models.CreatePatchArtifactResponse {
		t.Helper()
		status, raw := f.multipart(t, fmt.Sprintf("%s/patches/%d/artifacts", app, ios.ID), f.owner, map[string]string{"platform": "ios", "arch": "x64", "size": "3", "hash": "extra"})
		var result models.CreatePatchArtifactResponse
		if status != want || json.Unmarshal(raw, &result) != nil {
			t.Fatalf("add arch %d: %s", status, raw)
		}
		return result
	}
	checkArch := func(client string, want bool) {
		t.Helper()
		body := fmt.Sprintf(`{"app_id":%q,"release_version":%q,"platform":"ios","arch":"x64","client_id":%q}`, f.app.ID.String(), f.release.Version, client)
		status, raw := f.request(t, "POST", "/api/v1/patches/check", "", "application/json", body)
		var result models.PatchCheckResponse
		if status != 200 || json.Unmarshal(raw, &result) != nil || result.PatchAvailable != want {
			t.Fatalf("supplemental arch %d: %s", status, raw)
		}
	}
	extra := addArch(201)
	checkArch(included, false)
	if body := call("GET", list, "", 200); bytes.Contains(body, []byte(`"arch":"x64"`)) {
		t.Fatalf("pending arch listed: %s", body)
	}
	if retry := addArch(201); retry.ID != extra.ID {
		t.Fatalf("retry changed registration %d to %d", extra.ID, retry.ID)
	}
	upload, e := url.Parse(extra.URL)
	if e != nil {
		t.Fatal(e)
	}
	if status, body := f.request(t, "POST", upload.RequestURI(), "", "application/octet-stream", "abc"); status != 200 {
		t.Fatalf("upload %d: %s", status, body)
	}
	checkArch(included, true)
	checkArch(excluded, false)
	addArch(409)
	if body := call("GET", list, "", 200); !bytes.Contains(body, []byte(`"arch":"x64"`)) {
		t.Fatalf("completed arch missing: %s", body)
	}
	call("PUT", p+"/rollout", `{"rollout_percentage":100,"platforms":["android"]}`, 204)
	if !check("android", excluded).PatchAvailable || check("ios", excluded).PatchAvailable {
		t.Fatal("platform rollout leaked")
	}
	call("POST", p+"/rollback", `{"platforms":["android"]}`, 204)
	call("POST", p+"/rollback", `{"platforms":["android"]}`, 304)
	if r := check("android", included); r.PatchAvailable || !slices.Equal(r.RolledBackPatchNumbers, []int{2}) {
		t.Fatalf("android rollback: %+v", r)
	}
	if r := check("ios", included); !r.PatchAvailable || len(r.RolledBackPatchNumbers) != 0 {
		t.Fatalf("ios rollback leaked: %+v", r)
	}
	call("PUT", p+"/rollout", `{"rollout_percentage":100}`, 409)
	data := call("GET", list, "", 200)
	for _, v := range []string{`"git_dirty":false`, `"git_sha":"a0f1"`, `"link_key":"commit"`, `"notes":"shipping"`} {
		if !bytes.Contains(data, []byte(v)) {
			t.Fatalf("missing %s: %s", v, data)
		}
	}
	adoption := func(all bool, platforms ...string) {
		t.Helper()
		data := call("GET", app+"/metrics/patch-adoption", "", 200)
		var a patchAdoptionResponse
		if json.Unmarshal(data, &a) != nil || len(a.Patches) != 1 || a.Patches[0].PatchNumber != 2 ||
			!slices.Equal(a.Patches[0].TargetPlatforms, []string{"android", "ios"}) ||
			!slices.Equal(a.Patches[0].RolledBackPlatforms, platforms) || a.Patches[0].IsRolledBack != all {
			t.Fatalf("adoption: %s", data)
		}
	}
	adoption(false, "android")
	call("POST", p+"/rollforward", "", 409)
	call("POST", p+"/rollback", "null", 400)
	call("POST", p+"/rollback", `{"platform":["android"]}`, 400)
	call("POST", p+"/rollback", "", 204)
	adoption(true, "android", "ios")
	other := allocate("linux", "commit", 201)
	if other.Link.Reason != "number_rolled_back" || other.Link.LinkNumber != 2 || other.Number != 3 {
		t.Fatalf("linked to revoked number: %+v", other)
	}
	call("POST", p+"/rollforward", "", 204)
	adoptionData := call("GET", list, "", 200)
	if bytes.Contains(adoptionData, []byte(`"is_rolled_back":true`)) {
		t.Fatalf("failed to restore all: %s", adoptionData)
	}
	call("PUT", p+"/rollout", `{"rollout_percentage":100}`, 204)
	if err = f.db.AddPatchTargetDevice(ctx, ios.ID, "allow"); err != nil {
		t.Fatal(err)
	}
	if check("ios", "").PatchAvailable || check("ios", "deny").PatchAvailable || !check("ios", "allow").PatchAvailable {
		t.Fatal("targeting bypassed")
	}
}

func TestPendingArchitectureKeepsPreviousOffer(t *testing.T) {
	f := newPatchCheckFixture(t)
	ctx := t.Context()
	f.createPatch(t, 1, time.Now().Add(time.Hour))
	p, err := f.db.CreatePatch(ctx, f.releaseID, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.CreatePatchArtifact(ctx, p.ID, "aarch64", testPlatform, "arm", "new/arm", 3, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err = f.storage.UploadObject(ctx, "new/arm", bytes.NewBufferString("arm"), 3, "application/octet-stream", false); err != nil {
		t.Fatal(err)
	}
	if err = f.db.PromotePatch(ctx, p.ID, f.channelID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.CreatePatchArtifact(ctx, p.ID, testArch, testPlatform, "x64", "new/x64", 3, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		r := f.patchCheck(t, &models.PatchCheckRequest{AppID: f.appID.String(), ReleaseVersion: testReleaseVersion, Arch: testArch, Platform: testPlatform, Channel: "stable"})
		if !r.PatchAvailable || r.Patch == nil || r.Patch.Number != want {
			t.Fatalf("want %d, got %+v", want, r.Patch)
		}
	}
	check(1)
	if err = f.storage.UploadObject(ctx, "new/x64", bytes.NewBufferString("x64"), 3, "application/octet-stream", false); err != nil {
		t.Fatal(err)
	}
	check(2)
}
