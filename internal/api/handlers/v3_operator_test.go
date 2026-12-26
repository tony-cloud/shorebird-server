package handlers

import (
	"context"
	"net/http"
	"path"
	"strconv"
	"testing"

	"github.com/google/uuid"
	v3 "github.com/shorebird-server/internal/selection/v3"
)

func (f *serviceFixture) activationGroups(t *testing.T) {
	t.Helper()
	platform := val(f.target, "platform")
	arches := []any{f.target["arch"]}
	groupPath := f.appPath + "/patch-groups/"
	f.call(t, "POST", groupPath+"prior/releases", f.owner, obj{"release_versions": []any{"v3"}}, 200)
	disable := f.mut(obj{"platform": platform, "status": "inactive", "arches": arches})
	if _, ok := f.call(t, "PATCH", f.path, f.owner, disable, 200)["patch_groups"]; ok {
		t.Fatal("an activation without groups changed the receipt shape")
	}
	state := func(status string, names ...string) {
		t.Helper()
		release := f.call(t, "GET", f.path, f.reader, nil, 200)["release"].(obj)
		if release["platform_statuses"].(obj)[platform] != status || !same(release["patch_groups"], names) {
			t.Fatalf("release status %v groups %v, want %s %v", release["platform_statuses"], release["patch_groups"], status, names)
		}
	}
	groups := []any{"beta", "alpha", "beta"}
	body := f.mut(obj{"platform": platform, "arches": arches, "status": "active", "patch_groups": groups})
	f.call(t, "PATCH", f.path, f.reader, body, 403)
	f.call(t, "PATCH", f.path, f.owner, obj{"patch_groups": groups}, 400)
	f.call(t, "POST", f.path+"/patches", f.owner, f.mut(obj{"patch_groups": groups}), 400)
	for _, bad := range []any{nil, []any{}, []any{123}, []any{"a", "a", "a", "a", "a", "a", "a", "a", "a", "a", "a"}} {
		request := clone(body)
		request["patch_groups"] = bad
		f.call(t, "PATCH", f.path, f.owner, request, 400)
	}
	for _, test := range []struct {
		field  string
		value  any
		status int
		code   string
	}{
		{"expected_generation", "2", 409, "authority_conflict"},
		{"arches", []any{"arm"}, 409, "scope_mismatch"},
		{"patch_groups", []any{"alpha", "bad/group"}, 400, "invalid_patch_group_name"},
		{"patch_groups", []any{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}, 409, "patch_group_limit_exceeded"},
	} {
		request := clone(body)
		request[test.field] = test.value
		if got := f.call(t, "PATCH", f.path, f.owner, request, test.status)["code"]; got != test.code {
			t.Fatalf("%s returned %v, want %s", test.field, got, test.code)
		}
		state("inactive", "prior")
	}
	f.call(t, "GET", groupPath+"alpha", f.reader, nil, 404)
	f.call(t, "GET", groupPath+"a", f.reader, nil, 404)

	// All rejected mutations reused this request ID. Only the successful
	// transaction may reserve it, including under concurrent retries.
	codes, receipts := f.parallel(t, "PATCH", f.path, f.owner, body, 2)
	if codes[0] != 200 || codes[1] != 200 || !same(receipts[0], receipts[1]) || !same(receipts[0]["patch_groups"], groups) {
		t.Fatalf("activation returned %v with receipts %v", codes, receipts)
	}
	if _, err := v3.Parse("activation-response", v3.Canonical(receipts[0]), v3.Control); err != nil {
		t.Fatal(err)
	}
	state("active", "alpha", "beta", "prior")
	if code := f.call(t, "POST", groupPath+"alpha/rollback", f.owner, obj{}, 409)["code"]; code != "selection_protocol_mismatch" {
		t.Fatalf("group rollback returned %v", code)
	}
	conflict := clone(body)
	conflict["patch_groups"] = []any{"alpha", "beta", "beta"}
	if code := f.call(t, "PATCH", f.path, f.owner, conflict, 409)["code"]; code != "selection_conflict" {
		t.Fatalf("reordered membership returned %v", code)
	}
	f.call(t, "DELETE", groupPath+"beta/releases/"+path.Base(f.path), f.owner, nil, 204)
	f.rotate(t)
	if replay := f.call(t, "PATCH", f.path, f.owner, body, 200); !same(replay, receipts[0]) {
		t.Fatalf("historical activation receipt changed: %v", replay)
	}
	state("active", "alpha", "prior")
}

func TestV3PatchOperators(t *testing.T) {
	f := newServiceFixture(t, newAPIFixture(t), true)
	patch := f.patch(t, "operator", "0")
	patchID, err := strconv.Atoi(patch.pid)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := f.db.CreateChannel(context.Background(), f.app.ID, "operator-track")
	if err != nil {
		t.Fatal(err)
	}
	legacy := f.call(t, "POST", f.appPath+"/patches/promote", f.owner, obj{
		"patch_id": patchID, "channel_id": channel.ID,
	}, 409)
	if legacy["code"] != "selection_protocol_mismatch" {
		t.Fatalf("legacy promotion returned %v", legacy["code"])
	}

	rollbackPath := f.path + "/patches/" + patch.pid + "/rollback"
	rollforwardPath := f.path + "/patches/" + patch.pid + "/rollforward"
	status, _ := f.request(t, "POST", rollbackPath, f.owner, "", "")
	if status != http.StatusBadRequest {
		t.Fatalf("empty legacy rollback returned %d", status)
	}
	state := func(want bool) {
		t.Helper()
		list := f.call(t, "GET", f.path+"/patches", f.owner, nil, 200)
		patches := elems(list["patches"])
		if len(patches) != 1 || patches[0]["is_rolled_back"] != want || patches[0]["channel"] != "" {
			t.Fatalf("patch projection %v, want rolled-back=%v and no legacy channel", patches, want)
		}
	}
	state(false)
	rollback := f.mut(obj{"action": "rollback"})
	rolledBack := f.call(t, "POST", rollbackPath, f.owner, rollback, 200)
	if rolledBack["generation"] != "1" || rolledBack["patch_id"] != patch.pid || rolledBack["action"] != "rollback" {
		t.Fatalf("rollback receipt %v", rolledBack)
	}
	state(true)
	f.call(t, "POST", rollforwardPath, f.owner, f.mut(obj{"action": "rollforward"}), 200)
	state(false)

	f.rotate(t)
	replayed := f.call(t, "POST", rollbackPath, f.owner, rollback, 200)
	if !same(replayed, rolledBack) {
		t.Fatalf("historical rollback receipt changed: %v", replayed)
	}
	conflicting := clone(rollback)
	conflicting["expected_generation"] = f.cas["expected_generation"]
	conflicting["expected_delegation_sha256"] = f.cas["expected_delegation_sha256"]
	f.call(t, "POST", rollbackPath, f.owner, conflicting, 409)
	stale := clone(rollback)
	stale["request_id"] = uuid.NewString()
	f.call(t, "POST", rollbackPath, f.owner, stale, 409)
	state(false)
}
