package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestTimedRollout(t *testing.T) {
	zone, pause, minutes := "America/New_York", true, int64(90)
	r := RolloutRequest{Timezone: &zone, PauseWeekends: &pause, Steps: []RolloutStep{{1, &minutes}, {30, &minutes}, {100, nil}}}
	if err := r.validate("rollout"); err != nil {
		t.Fatal(err)
	}
	friday := time.Date(2026, 3, 7, 4, 0, 0, 0, time.UTC)
	monday := time.Date(2026, 3, 9, 4, 0, 0, 0, time.UTC)
	v, err := r.start(friday, 0)
	if err != nil || !v.NextStepAt.Equal(monday) {
		t.Fatalf("weekend across DST: %+v %v", v, err)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	for when, want := range map[time.Time]float64{monday.Add(-1): 1, monday: 30, monday.Add(90 * time.Minute): 100} {
		active, err := activeRollout(string(raw), when)
		if err != nil || active.Percentage != want || (want == 100) != (active.NextStepAt == nil) {
			t.Fatalf("%v: %+v %v", when, active, err)
		}
	}
	for _, bad := range []string{
		`{}`, `{"rollout_steps":[]}`, `{"rollout_steps":[{"percentage":1},{"percentage":100}]}`,
		`{"rollout_steps":[{"percentage":10,"duration_minutes":5},{"percentage":10,"duration_minutes":1},{"percentage":100}]}`,
		`{"rollout_steps":[{"percentage":10,"duration_minutes":1},{"percentage":100}],"rollout_timezone":"Bad/Zone"}`,
		`{"rollout_steps":[{"percentage":10,"duration_minutes":1},{"percentage":100}],"rollout_percentage":10}`,
	} {
		var invalid RolloutRequest
		if json.Unmarshal([]byte(bad), &invalid) != nil || invalid.validate("rollout") == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestPatchLifecycleSQLite(t *testing.T) {
	s, err := NewSqliteStore(filepath.Join(t.TempDir(), "patch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	testPatchLifecycle(t, s)
}

func TestPatchLifecyclePostgres(t *testing.T) {
	s, _, _ := postgresSchema(t)
	if _, err := s.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.withPatchSnapshot(t.Context(), func(tx selectionTx) error {
		var isolation string
		if err := tx.row(t.Context(), "SHOW transaction_isolation").Scan(&isolation); err != nil {
			return err
		}
		if isolation != "repeatable read" {
			return fmt.Errorf("patch check isolation: %s", isolation)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	testPatchLifecycle(t, s)
}

func testPatchLifecycle(t *testing.T, s interface {
	Store
	transactionStore
}) {
	ctx := t.Context()
	org, err := s.CreateOrganization(ctx, "team", "team")
	if err != nil {
		t.Fatal(err)
	}
	app, err := s.CreateApp(ctx, org, "app")
	if err != nil {
		t.Fatal(err)
	}
	release, err := s.CreateRelease(ctx, app.ID, "version", "rev", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := s.CreateChannel(ctx, app.ID, "stable")
	if err != nil {
		t.Fatal(err)
	}
	allocate := func(platform, key string) PatchAllocationResult {
		t.Helper()
		p, e := s.AllocatePatch(ctx, app.ID, PatchAllocation{ReleaseID: release.ID, Platform: platform, LinkKey: &key})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	first := allocate("ios", "a")
	second := allocate("ios", "b")
	if p := allocate("ios", "a"); p.Link.Reason != "platform_has_newer_patch" || p.Link.PlatformPatchNumber != 2 || p.Number != 3 {
		t.Fatalf("linked older number: %+v", p)
	}
	verified := VerifiedPatchArtifacts{}
	for _, p := range []PatchAllocationResult{first, second} {
		a, err := s.CreatePatchArtifact(ctx, p.ID, "aarch64", "ios", "hash", fmt.Sprint(p.ID), 5, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		verified.Record(*a, true)
	}
	if _, err = s.ChangePatch(ctx, app.ID, PatchChange{PatchID: first.ID, Action: "promote", ChannelID: channel.ID}); PatchActionCode(err) != "patch_upload_conflict" {
		t.Fatalf("stale upload preflight: %v", err)
	}
	if _, err = s.ChangePatch(ctx, app.ID, PatchChange{Verified: verified, PatchID: first.ID, Action: "promote", ChannelID: channel.ID}); err != nil {
		t.Fatal(err)
	}
	minute := int64(1)
	schedule := RolloutRequest{Steps: []RolloutStep{{10, &minute}, {100, nil}}}
	if _, err = s.ChangePatch(ctx, app.ID, PatchChange{Verified: verified, PatchID: second.ID, Action: "promote", ChannelID: channel.ID, RolloutRequest: schedule}); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		patch, rb, e := s.DevicePatchCandidates(ctx, app.ID, release.ID, "stable", "aarch64", "ios", "")
		if e != nil || len(patch) == 0 || patch[0].ID != want || len(rb) != 0 {
			t.Fatalf("got %+v %v %v, want %d", patch, rb, e, want)
		}
	}
	check(first.ID)
	past, err := schedule.start(time.Now().UTC().Add(-time.Hour), 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(past)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.withTx(ctx, func(tx selectionTx) error {
		return tx.exec(ctx, "UPDATE patch_channels SET rollout=$1 WHERE patch_id=$2", string(raw), second.ID)
	}); err != nil {
		t.Fatal(err)
	}
	check(second.ID)
	patches, err := s.ListLifecyclePatches(ctx, release.ID)
	if err != nil || len(patches) != 3 || patches[1].Percentage != 100 || patches[1].Steps != nil {
		t.Fatalf("past deadline: %+v %v", patches, err)
	}
	if _, err = s.ChangePatch(ctx, app.ID, PatchChange{PatchID: second.ID, Action: "rollback"}); err != nil {
		t.Fatal(err)
	}
	patch, rb, err := s.DevicePatchCandidates(ctx, app.ID, release.ID, "stable", "aarch64", "ios", "")
	if err != nil || len(patch) == 0 || patch[0].ID != first.ID || !slices.Equal(rb, []int{2}) {
		t.Fatalf("unexpected rollback: %+v %v %v", patch, rb, err)
	}
	for _, protocol := range []int{2, 3} {
		r, err := s.CreateReleaseWithProtocol(ctx, app.ID, fmt.Sprint(protocol), "rev", nil, nil, protocol)
		if err != nil {
			t.Fatal(err)
		}
		key := "key"
		if _, err = s.AllocatePatch(ctx, app.ID, PatchAllocation{ReleaseID: r.ID, Platform: "ios", LinkKey: &key}); !errors.Is(err, ErrSelectionProtocol) {
			t.Fatalf("v%d linked via legacy allocation: %v", protocol, err)
		}
	}
	if err := s.SetAppArchived(ctx, app.ID, org, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateReleaseArtifact(ctx, release.ID, "x64", "ios", "hash", "late-release", 20, false, nil); !errors.Is(err, ErrAppArchived) {
		t.Fatalf("release artifact after archive: %v", err)
	}
	if _, err := s.CreatePatchArtifact(ctx, first.ID, "x64", "ios", "hash", "late-patch", 20, nil, nil, nil); !errors.Is(err, ErrAppArchived) {
		t.Fatalf("patch artifact after archive: %v", err)
	}
	if err := s.withTx(ctx, func(tx selectionTx) error {
		var count int
		if err := tx.row(ctx, `SELECT COUNT(*) FROM artifact_storage_namespaces WHERE storage_key IN ('late-release','late-patch')`).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return fmt.Errorf("archived app claimed %d storage keys", count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

}
