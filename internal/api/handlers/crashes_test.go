package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/shorebird-server/internal/db"
)

func TestCrashReporting(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	appPath := "/api/v1/apps/" + f.app.ID.String()
	path := appPath + "/crashes"
	request := func(method, url, token, body string, want int) []byte {
		t.Helper()
		status, data := f.request(t, method, url, token, "application/json", body)
		if status != want {
			t.Fatalf("%s %s got %d want %d: %s", method, url, status, want, data)
		}
		return data
	}
	enable := `{"crash_reporting_enabled":true}`
	report := fmt.Sprintf(`{"release_id":%d,"platform":"android","arch":"arm64","patch_number":0,
		"signal":11,"raw_frames":[{"image_kind":"release","pc_offset":42}],"occurred_at":"2025-07-14T01:02:03Z"}`, f.release.ID)
	request("GET", path+"/summary", "", "", 401)
	request("POST", path, f.owner, report, 403)
	request("PUT", path+"/settings", f.reader, enable, 403)
	request("PUT", path+"/settings", f.owner, "{}", 400)
	request("PUT", path+"/settings", f.owner, enable, 204)
	if data := request("GET", appPath, f.owner, "", 200); !bytes.Contains(data, []byte(`"crash_reporting_enabled":true`)) {
		t.Fatalf("missing opt-in: %s", data)
	}
	request("POST", path, f.reader, report, 403)
	request("GET", path+"/groups", f.outsider, "", 403)
	request("POST", path, f.owner, report, 404)
	if _, err := f.db.CreateReleaseArtifact(ctx, f.release.ID, "arm64", "android", "hash", "release", 1, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.CreatePatchArtifact(ctx, f.patch.ID, "arm64", "android", "hash", "patch", 1, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		report + "{}",
		strings.Replace(report, `"pc_offset":42`, `"pc_offset":-1`, 1),
		strings.Replace(report, `"pc_offset":42`, `"symbol":"forged"`, 1),
		strings.Replace(report, `"patch_number":0`, `"patch_number":-1`, 1),
		strings.Replace(report, `"signal":11`, `"device_id":"private"`, 1),
	} {
		request("POST", path, f.owner, bad, 400)
	}
	request("POST", path, f.owner, report+strings.Repeat(" ", 64<<10), 413)
	request("POST", path, f.owner, strings.Replace(report, `"patch_number":0`, `"patch_number":2`, 1), 404)
	request("POST", path, f.owner, strings.Replace(report, `"arm64"`, `"arm"`, 1), 404)
	for _, suffix := range []string{"/summary?since=oops", "/groups?cursor=bad", "/groups?release_id=0", "/groups?patch_number=-1", "/groups?per_page=101", "/groups/1?events_limit=0"} {
		request("GET", path+suffix, f.reader, "", 400)
	}
	if data := request("GET", path+"/groups", f.reader, "", 200); !bytes.Contains(data, []byte(`"groups":[]`)) {
		t.Fatalf("expected empty list: %s", data)
	}
	var first db.CrashReceipt
	if err := json.Unmarshal(request("POST", path, f.owner, report, 201), &first); err != nil {
		t.Fatal(err)
	}
	uploadCrashTestSymbols(t, f)
	earlier := strings.Replace(report, "07-14", "07-13", 1)
	request("POST", path, f.owner, earlier, 201)
	patch := strings.Replace(report, `"patch_number":0`, `"patch_number":1`, 1)
	request("POST", path, f.owner, strings.Replace(patch, `"release"`, `"vmcode"`, 1), 201)
	var summary db.CrashSummary
	for suffix, want := range map[string]int64{"": 3, "?platform=ios": 0, "?release_id=999": 0, "?since=2025-07-14T00:00:00Z": 2} {
		data := request("GET", path+"/summary"+suffix, f.reader, "", 200)
		if err := json.Unmarshal(data, &summary); err != nil || summary.TotalEvents != want || summary.CrashRateBasisPoints != nil ||
			(want == 3 && (summary.SymbolicatedEvents != 1 || summary.GroupCount != 2 || summary.LastCrashAt == nil)) {
			t.Fatalf("unexpected summary %s: %s (%v)", suffix, data, err)
		}
	}
	var page struct {
		Groups []db.CrashGroup `json:"groups"`
		Cursor string          `json:"next_cursor"`
	}
	data := request("GET", path+"/groups?per_page=1", f.reader, "", 200)
	if err := json.Unmarshal(data, &page); err != nil || len(page.Groups) != 1 || page.Groups[0].PatchNumber != 1 || page.Cursor == "" {
		t.Fatalf("first page: %s (%v)", data, err)
	}
	for _, query := range []string{"?cursor=" + page.Cursor, "?patch_number=0"} {
		data = request("GET", path+"/groups"+query, f.reader, "", 200)
		if err := json.Unmarshal(data, &page); err != nil || len(page.Groups) != 1 || page.Groups[0].ID != first.GroupID ||
			page.Groups[0].Frames[0].Symbol != "main" || bytes.Contains(data, []byte("next_cursor")) {
			t.Fatalf("base group: %s (%v)", data, err)
		}
	}
	groupPath := fmt.Sprintf("/groups/%d", first.GroupID)
	var detail db.CrashDetail
	data = request("GET", path+groupPath, f.reader, "", 200)
	if err := json.Unmarshal(data, &detail); err != nil || detail.Group.EventCount != 2 || detail.Group.FirstSeenAt.Day() != 13 || detail.Group.LastSeenAt.Day() != 14 ||
		len(detail.RecentEvents) != 2 || detail.RecentEvents[0].ID != first.ID || detail.RecentEvents[0].IsSymbolicated ||
		!detail.RecentEvents[1].IsSymbolicated || detail.RecentEvents[1].RawFrames[0].Symbol != "" || detail.RecentEvents[1].ResolvedFrames[0].Symbol != "main" {
		t.Fatalf("detail: %s (%v)", data, err)
	}
	data = request("GET", path+groupPath+"?events_limit=1", f.reader, "", 200)
	if err := json.Unmarshal(data, &detail); err != nil || len(detail.RecentEvents) != 1 {
		t.Fatalf("limited detail: %s", data)
	}

	other, err := f.db.CreateApp(ctx, f.app.OrganizationID, "second")
	if err != nil {
		t.Fatal(err)
	}
	otherPath := "/api/v1/apps/" + other.ID.String() + "/crashes"
	request("PUT", otherPath+"/settings", f.owner, enable, 204)
	request("GET", otherPath+groupPath, f.owner, "", 404)
	request("POST", otherPath, f.owner, report, 404)
	if _, err := f.db.CreateReleaseArtifact(ctx, f.release.ID, "xcarchive", "ios", "ios-hash", "archive", 1, false, nil); err != nil {
		t.Fatal(err)
	}
	ios := strings.NewReplacer("android", "ios", "arm64", "aarch64").Replace(report)
	request("POST", path, f.owner, ios, 201)
	request("POST", path, f.owner, strings.Replace(ios, "aarch64", "x86_64", 1), 404)
	request("PUT", path+"/settings", f.owner, `{"crash_reporting_enabled":false}`, 204)
	request("GET", path+groupPath, f.owner, "", 403)
	request("POST", path, f.owner, report, 403)
}

func TestCrashDesktopArmArchives(t *testing.T) {
	f := newAPIFixture(t)
	ctx := t.Context()
	if err := f.db.SetCrashReporting(ctx, f.app.ID, f.app.OrganizationID, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ platform, tag string }{
		{"windows", "win_archive_arm64"},
		{"windows", "win_archive_aarch64"},
		{"linux", "bundle_arm64"},
		{"linux", "bundle_aarch64"},
	} {
		t.Run(tc.tag, func(t *testing.T) {
			release, err := f.db.CreateRelease(ctx, f.app.ID, tc.tag, "rev", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.db.CreateReleaseArtifact(ctx, release.ID, tc.tag, tc.platform, "hash", tc.tag, 1, false, nil); err != nil {
				t.Fatal(err)
			}
			for arch, want := range map[string]int{"arm64": 201, "aarch64": 201, "x86_64": 404} {
				data := fmt.Sprintf(`{"release_id":%d,"platform":%q,"arch":%q,"patch_number":0,
					"raw_frames":[{"image_kind":"release","pc_offset":42}],"occurred_at":"2025-07-14T01:02:03Z"}`, release.ID, tc.platform, arch)
				status, body := f.request(t, "POST", "/api/v1/apps/"+f.app.ID.String()+"/crashes", f.owner, "application/json", data)
				if status != want {
					t.Errorf("arch %s got %d want %d: %s", arch, status, want, body)
				}
			}
		})
	}
}

// SBSY v1 with one release image and one range [40,44) named main.
func crashTestIndex() []byte {
	b := make([]byte, 40)
	copy(b, "SBSY")
	b[4], b[8], b[12], b[16] = 1, 1, 1, 13
	b[28], b[32], b[36] = 40, 4, 8
	return append(b, []byte("release\x00main\x00")...)
}

func uploadCrashTestSymbols(t *testing.T, f *apiFixture) {
	t.Helper()
	ctx := context.Background()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(crashTestIndex()); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	u := db.BuildUpload{OrganizationID: f.app.OrganizationID, AppID: f.app.ID, ReleaseID: f.release.ID, TokenHash: "crash-test", Kind: "release", Platform: "android", Arch: "arm64", Compression: "gzip", Size: int64(b.Len())}
	assets := f.db.BuildAssets()
	if err := assets.OpenUploads(ctx, []db.BuildUpload{u}); err != nil {
		t.Fatal(err)
	}
	chunk := db.BuildChunk{TokenHash: u.TokenHash, Total: u.Size, Body: b.Bytes()}
	_, err := assets.Append(ctx, chunk, func(_ db.BuildUpload, r io.Reader) (string, string, error) {
		const key = "crash/test.sbsymbols.gzip"
		return key, "digest", f.objects.UploadObject(ctx, key, r, u.Size, "application/octet-stream", false)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCrashSymbolIndex(t *testing.T) {
	data := crashTestIndex()
	encoder, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer encoder.Close()
	index := readCrashSymbols(bytes.NewReader(encoder.EncodeAll(data, nil)), "app.sbsymbols.zstd")
	if index == nil {
		t.Fatal("missing index")
	}
	for offset, want := range map[uint32]string{39: "", 40: "main", 43: "main", 44: ""} {
		if got := index.lookup(db.CrashFrame{ImageKind: "release", PCOffset: offset}); got != want {
			t.Fatalf("offset %d: %q", offset, got)
		}
	}
	if index.lookup(db.CrashFrame{ImageKind: "vmcode", PCOffset: 42}) != "" {
		t.Fatal("resolved another image")
	}
	for i := range data {
		if parseCrashSymbols(data[:i]) != nil {
			t.Fatalf("truncated after %d bytes", i)
		}
	}
	unsorted := append([]byte{}, data[:40]...)
	unsorted = append(unsorted, data[24:]...)
	binary.LittleEndian.PutUint32(unsorted[12:], 2)
	binary.LittleEndian.PutUint32(unsorted[44:], 39)
	if parseCrashSymbols(unsorted) != nil {
		t.Fatal("accepted out of order ranges")
	}
}
