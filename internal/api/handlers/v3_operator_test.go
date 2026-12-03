package handlers

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	"github.com/google/uuid"
)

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
