package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
)

func buildRequest(t *testing.T, f *apiFixture, method, path, token, body string, status int) []byte {
	t.Helper()
	got, data := f.request(t, method, path, token, "application/json", body)
	if got != status {
		t.Fatalf("%s %s: got %d, expected %d: %s", method, path, got, status, data)
	}
	return data
}

func putBuild(t *testing.T, f *apiFixture, url, contentRange, body string, status int, wantRange string) {
	t.Helper()
	req, err := http.NewRequest("PUT", f.server.URL+url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Range", contentRange)
	resp, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != status || resp.Header.Get("Range") != wantRange || resp.Header.Get("Location") != "" {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s: got %d (%s) %s", contentRange, resp.StatusCode, resp.Header.Get("Range"), data)
	}
}

func TestBuildRunHistoryAndPrivateUpload(t *testing.T) {
	f := newAPIFixture(t)
	path := "/api/v1/apps/" + f.app.ID.String() + "/runs"
	const base = `{"run_id":"one","command":"release","platform":"ios","outcome":"succeeded","dry_run":false,"started_at":"2025-01-02T00:00:00Z","duration_ms":8`
	buildRequest(t, f, "POST", path, f.reader, base+"}", 403)
	buildRequest(t, f, "POST", path, f.owner, base+`,"build_flags":{"dart_define_count":1,"dart_defines":{"private":"secret"}}}`, 400)
	data := buildRequest(t, f, "POST", path, f.owner, base+"}", 201)
	var result struct {
		ID      int
		Uploads []struct {
			URL      string `json:"upload_url"`
			SharedBy string `json:"shared_by"`
		} `json:"artifact_uploads"`
	}
	if err := json.Unmarshal(data, &result); err != nil || result.ID == 0 {
		t.Fatalf("run: %s", data)
	}
	link := fmt.Sprintf("%s/%d", path, result.ID)
	release := fmt.Sprintf(`{"release_id":%d}`, f.release.ID)
	buildRequest(t, f, "PATCH", link, f.owner, release, 409)
	f.registerBaseline(t, `{"mode":"unsigned"}`)
	buildRequest(t, f, "PATCH", link, f.owner, release, 204)
	buildRequest(t, f, "PATCH", link, f.owner, release, 204)
	buildRequest(t, f, "PATCH", link, f.owner, `{"release_id":555}`, 409)
	patch := strings.Replace(base, "release", "patch", 1) + `,"artifacts":[{"kind":"debug_bundle","size_bytes":5}]`
	data = buildRequest(t, f, "POST", path, f.owner, patch+"}", 201)
	if bytes.Contains(data, []byte("artifact_uploads")) {
		t.Fatal("offered debug upload without consent")
	}
	data = buildRequest(t, f, "POST", path, f.owner, patch+`,"share_debug_info":true}`, 201)
	if err := json.Unmarshal(data, &result); err != nil || len(result.Uploads) != 1 || result.Uploads[0].SharedBy != "flag" {
		t.Fatalf("grants: %s", data)
	}
	u := result.Uploads[0].URL
	putBuild(t, f, u, "bytes */5", "", 308, "")
	putBuild(t, f, u, "bytes 0-1/7", "ab", 400, "")
	putBuild(t, f, u, "bytes 0-1/5", "ab", 308, "bytes=0-1")
	putBuild(t, f, u, "bytes 0-1/5", "ab", 400, "")
	putBuild(t, f, u, "bytes */5", "", 308, "bytes=0-1")
	putBuild(t, f, u, "bytes 2-4/5", "cd", 400, "")
	putBuild(t, f, u, "bytes 2-4/5", "cde", 200, "")
	putBuild(t, f, u, "bytes */5", "", 200, "")
	putBuild(t, f, u, "bytes 0-4/5", "other", 404, "")
	buildRequest(t, f, "GET", path, f.outsider, "", 403)
	data = buildRequest(t, f, "GET", path, f.reader, "", 200)
	var history struct {
		Runs []db.RunRecord `json:"runs"`
	}
	if err := json.Unmarshal(data, &history); err != nil || len(history.Runs) != 3 || !history.Runs[0].Uploaded || history.Runs[2].ReleaseID == nil || *history.Runs[2].ReleaseID != f.release.ID || bytes.Contains(data, []byte("token=")) {
		t.Fatalf("history: %s", data)
	}
}

func TestBuildSymbolOptIn(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	path := fmt.Sprintf("/api/v1/apps/%s/releases/%d/symbols", f.app.ID, f.release.ID)
	const req = `{"platform":"ios","arch":"arm64","format":"sbsymbols","compression":"gzip","size":3}`
	buildRequest(t, f, "POST", path, f.owner, req, 403)
	if err := f.db.SetCrashReporting(ctx, f.app.ID, f.app.OrganizationID, true); err != nil {
		t.Fatal(err)
	}
	buildRequest(t, f, "POST", path, f.owner, strings.Replace(req, "arm64", "../arm", 1), 400)
	data := buildRequest(t, f, "POST", path, f.owner, req, 200)
	var u struct{ URL string }
	if err := json.Unmarshal(data, &u); err != nil {
		t.Fatal(err)
	}
	putBuild(t, f, u.URL, "bytes 0-2/3", "abc", 200, "")
	key, err := f.db.GetSymbolKey(ctx, f.app.ID, "release", f.release.ID, "ios", "arm64")
	if err != nil || !strings.HasSuffix(key, ".sbsymbols.gzip") {
		t.Fatalf("stored key %q: %v", key, err)
	}
	obj, err := f.objects.GetObject(ctx, key, false)
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Close()
	raw, err := io.ReadAll(obj)
	if err != nil || string(raw) != "abc" {
		t.Fatalf("symbol object %q %v", raw, err)
	}
	data = buildRequest(t, f, "POST", path, f.owner, req, 200)
	if err := json.Unmarshal(data, &u); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetCrashReporting(ctx, f.app.ID, f.app.OrganizationID, false); err != nil {
		t.Fatal(err)
	}
	if key, err = f.db.GetSymbolKey(ctx, f.app.ID, "release", f.release.ID, "ios", "arm64"); err != nil || key != "" {
		t.Fatal("read after opt-out")
	}
	putBuild(t, f, u.URL, "bytes 0-2/3", "xyz", 404, "")
	if err = f.db.SetCrashReporting(ctx, f.app.ID, f.app.OrganizationID, true); err != nil {
		t.Fatal(err)
	}
	org, err := f.db.CreateOrganization(ctx, "next", "team")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.UpdateAppOrganization(ctx, f.app.ID, f.app.OrganizationID, org); err != nil {
		t.Fatal(err)
	}
	putBuild(t, f, u.URL, "bytes 0-2/3", "xyz", 404, "")
}

func TestPatchAssetCommitAndDelivery(t *testing.T) {
	f := newAPIFixture(t)
	f.configure(t, testSigningMasterKey, PatchDeliveryConfig{})
	key, _, pub := f.signingKey(t)
	f.registerBaseline(t, fmt.Sprintf(`{"mode":"managed","key_id":%d}`, key))
	artifact := f.registerManagedPatch(t, strings.Repeat("b", 64))
	upload, err := url.Parse(artifact.URL)
	if err != nil {
		t.Fatal(err)
	}
	if status, data := f.request(t, "POST", upload.RequestURI(), "", "application/octet-stream", "patch"); status != 200 {
		t.Fatalf("code upload: %d %s", status, data)
	}
	root := fmt.Sprintf("/api/v1/apps/%s/patches/%d/assets/", f.app.ID, f.patch.ID)
	hash, empty := sha256Hex([]byte("abc")), sha256Hex(nil)
	req := fmt.Sprintf(`{"blobs":[{"hash":"%s","size":3},{"hash":"%s","size":0}]}`, hash, empty)
	t.Setenv("PATCH_DELIVERY_ENCRYPTION", "off")
	t.Setenv("SHOREBIRD_ASSET_FLUTTER_REVISIONS", "")
	buildRequest(t, f, "POST", root+"uploads", f.owner, req, 403)
	t.Setenv("SHOREBIRD_ASSET_FLUTTER_REVISIONS", f.release.FlutterRevision)
	buildRequest(t, f, "POST", root+"uploads", f.outsider, req, 403)
	buildRequest(t, f, "POST", root+"uploads", f.owner, strings.Replace(req, empty, hash, 1), 400)
	data := buildRequest(t, f, "POST", root+"uploads", f.owner, strings.Replace(req, "size\":3", "size\":104857601", 1), 413)
	if !bytes.Contains(data, []byte("patch_asset_limit_exceeded")) {
		t.Fatal(string(data))
	}
	data = buildRequest(t, f, "POST", root+"uploads", f.owner, req, 200)
	var grants struct{ Uploads []struct{ URL string } }
	if err := json.Unmarshal(data, &grants); err != nil || len(grants.Uploads) != 2 {
		t.Fatal(string(data))
	}
	entry := fmt.Sprintf(`{"hash":"%s","size":3,"encoding":"whole"}`, hash)
	zero := fmt.Sprintf(`{"hash":"%s","size":0,"encoding":"whole"}`, empty)
	assets := fmt.Sprintf(`{"a&":%s,"b":%s,"empty":%s}`, entry, entry, zero)
	commit := `{"assets":` + assets + "}"
	canonical := `{"version":1,"assets":` + assets + "}"
	buildRequest(t, f, "POST", root+"commit", f.owner, commit, 400)
	putBuild(t, f, grants.Uploads[0].URL, "bytes 0-2/3", "xyz", 400, "")
	putBuild(t, f, grants.Uploads[0].URL, "bytes 0-2/3", "abc", 200, "")
	putBuild(t, f, grants.Uploads[1].URL, "bytes */0", "", 200, "")
	for _, bad := range []string{"../x", "shorebird.yaml", "AssetManifest.bin", "assets//name", "b"} {
		buildRequest(t, f, "POST", root+"commit", f.owner, strings.Replace(commit, "a&", bad, 1), 400)
	}
	data = buildRequest(t, f, "POST", root+"commit", f.owner, commit, 200)
	var m db.PatchAssetManifest
	if err := json.Unmarshal(data, &m); err != nil || m.Hash != sha256Hex([]byte(canonical)) || m.Size != 3 {
		t.Fatalf("manifest %s", data)
	}
	verifyRSASignature(t, pub, []byte(m.Hash), m.Signature)
	data = buildRequest(t, f, "POST", root+"uploads", f.owner, req, 200)
	if err := json.Unmarshal(data, &grants); err != nil || len(grants.Uploads) != 2 {
		t.Fatal(string(data))
	}
	putBuild(t, f, grants.Uploads[0].URL, "bytes 0-2/3", "abc", 200, "")
	buildRequest(t, f, "POST", root+"commit", f.owner, commit, 200)
	buildRequest(t, f, "POST", root+"commit", f.owner, strings.Replace(commit, "a&", "x", 1), 409)
	ctx := context.Background()
	channel, err := f.db.CreateChannel(ctx, f.app.ID, "stable")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.PromotePatch(ctx, f.patch.ID, channel.ID); err != nil {
		t.Fatal(err)
	}
	buildRequest(t, f, "POST", root+"uploads", f.owner, req, 409)
	request := models.PatchCheckRequest{AppID: f.app.ID.String(), ReleaseVersion: f.release.Version, Platform: "ios", Arch: "aarch64", Channel: "stable", Nonce: uuid.NewString()}
	check := func() models.PatchCheckResponse {
		body, _ := json.Marshal(request)
		data := buildRequest(t, f, "POST", "/api/v1/patches/check", "", string(body), 200)
		var resp models.PatchCheckResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if check().PatchAvailable {
		t.Fatal("asset patch offered to incompatible client")
	}
	request.SupportsAssets = true
	resp := check()
	if resp.Patch == nil || resp.Patch.AssetManifest == nil || resp.Authentication == nil {
		t.Fatalf("no signed offer: %+v", resp)
	}
	offer := resp.Patch.AssetManifest
	signed, err := base64.StdEncoding.DecodeString(resp.Authentication.Payload)
	if err != nil || !bytes.Contains(signed, []byte(offer.ManifestURL)) {
		t.Fatal("unsigned asset reference")
	}
	verifyRSASignature(t, pub, signed, resp.Authentication.Signature)
	if got := buildRequest(t, f, "GET", offer.ManifestURL, "", "", 200); string(got) != canonical {
		t.Fatalf("manifest bytes %s", got)
	}
	if got := buildRequest(t, f, "GET", offer.BlobBaseURL+hash, "", "", 200); string(got) != "abc" {
		t.Fatal("bad blob")
	}
	buildRequest(t, f, "GET", offer.BlobBaseURL+strings.Repeat("a", 64), "", "", 404)
	t.Setenv("SHOREBIRD_ASSET_FLUTTER_REVISIONS", "")
	if check().PatchAvailable {
		t.Fatal("disabled revision still offered")
	}
	buildRequest(t, f, "GET", offer.ManifestURL, "", "", 404)
}

type windowsSigningStore struct {
	db.Store
	rows []db.ArtifactRow
}

func (s windowsSigningStore) GetReleaseArtifacts(context.Context, int, *string, *string) ([]db.ArtifactRow, error) {
	return s.rows, nil
}

func TestPatchAssetWindowsSigning(t *testing.T) {
	customer, unsigned := "customer", "unsigned"
	for _, arch := range []string{"win_archive_arm64", "win_archive_aarch64"} {
		baseline := db.ArtifactRow{Arch: arch, SigningMode: &customer}
		h := SigningHandler{DB: windowsSigningStore{rows: []db.ArtifactRow{baseline}}}
		policy, err := h.resolveReleaseSigningPolicy(context.Background(), 1, "windows", "")
		if err != nil || policy.Arch != arch {
			t.Fatalf("missing baseline %s: %v", arch, err)
		}
		for _, other := range []string{"win_archive", "windows_supplement_arm64", "windows_supplement_aarch64"} {
			h.DB = windowsSigningStore{rows: []db.ArtifactRow{baseline, {Arch: other, SigningMode: &unsigned}}}
			if _, err = h.resolveReleaseSigningPolicy(context.Background(), 1, "windows", ""); !errors.Is(err, db.ErrSigningPolicyConflict) {
				t.Fatalf("accepted conflicting %s and %s: %v", arch, other, err)
			}
		}
	}
}
