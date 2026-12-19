package db

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
)

func TestPatchGroupTransactionsSQLite(t *testing.T) {
	store, err := NewSqliteStore(t.TempDir() + "/groups.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	testPatchGroupTransactions(t, store)
}

func TestPatchGroupTransactionsPostgres(t *testing.T) {
	store, _, _ := postgresSchema(t)
	if _, err := store.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	testPatchGroupTransactions(t, store)
}

func testPatchGroupTransactions(t *testing.T, s Store) {
	ctx := context.Background()
	require := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	org, err := s.CreateOrganization(ctx, "groups", "team")
	require(err)
	app, err := s.CreateApp(ctx, org, "app")
	require(err)
	channel, err := s.CreateChannel(ctx, app.ID, "stable")
	require(err)
	other, err := s.CreateApp(ctx, org, "other")
	require(err)
	foreign, err := s.CreateRelease(ctx, other.ID, "foreign", "rev", nil, nil)
	require(err)
	release := func(version string, protocol int, groups ...string) *ReleaseRow {
		t.Helper()
		r, err := s.CreateGroupedRelease(ctx, ReleaseRow{Version: version, AppID: app.ID, FlutterRevision: "rev", SelectionProtocol: protocol}, groups)
		require(err)
		return r
	}
	verified := VerifiedPatchArtifacts{}
	createArtifact := func(release *ReleaseRow, platform string, link *string) int {
		t.Helper()
		p, err := s.AllocatePatch(ctx, app.ID, PatchAllocation{ReleaseID: release.ID, Platform: platform, LinkKey: link})
		require(err)
		artifact, err := s.CreatePatchArtifact(ctx, p.ID, "aarch64", platform, "hash", fmt.Sprintf("patch/%d", p.ID), 1, nil, nil, nil)
		require(err)
		verified[artifact.ID] = *artifact
		return p.ID
	}
	active := func(r *ReleaseRow, platform string) {
		t.Helper()
		require(s.UpdateReleasePlatformStatus(ctx, r.ID, platform, "active", nil))
	}
	first := release("z", 1, "all")
	second := release("a", 1, "all")
	release("draft", 1, "all")
	active(first, "ios")
	active(second, "ios")
	if _, err := s.AddPatchGroupReleases(ctx, app.ID, "foreign", []int{first.ID, foreign.ID}, nil); !errors.Is(err, ErrPatchGroupRelease) {
		t.Fatalf("foreign member: %v", err)
	}
	if _, err := s.GetPatchGroups(ctx, app.ID, "foreign", 0, 1); !errors.Is(err, ErrPatchGroupNotFound) {
		t.Fatalf("rejected membership created a group: %v", err)
	}
	action := func(kind string, basis int, platforms ...string) (*PatchGroupResult, error) {
		return s.ApplyPatchGroupAction(ctx, app.ID, "all", PatchGroupAction{Verified: verified, Action: kind, Channel: "stable", BasisPoints: basis, Platforms: platforms})
	}
	link := "linked"
	firstID := createArtifact(first, "ios", &link)
	androidID := createArtifact(first, "android", &link)
	active(first, "android")
	if _, err := action("promote", 1000); !errors.Is(err, ErrPatchGroupUnpatched) {
		t.Fatalf("unpatched member: %v", err)
	}
	secondID := createArtifact(second, "ios", nil)
	// A newer draft must not hide the most recent uploaded patch.
	_, err = s.AllocatePatch(ctx, app.ID, PatchAllocation{ReleaseID: second.ID, Platform: "ios"})
	require(err)
	promoted, err := action("promote", 1000, "ios")
	require(err)
	if !slices.Equal(promoted.PatchIDs, []int{firstID, secondID}) || !slices.Equal(promoted.ReleaseVersions, []string{"a", "z"}) || promoted.Channel != "stable" {
		t.Fatalf("promoted %+v", promoted)
	}
	patch := func(r *ReleaseRow, id int) LifecyclePatch {
		t.Helper()
		patches, err := s.ListLifecyclePatches(ctx, r.ID)
		require(err)
		for _, p := range patches {
			if p.ID == id {
				return p
			}
		}
		t.Fatalf("missing patch %d", id)
		return LifecyclePatch{}
	}
	if p := patch(first, androidID); p.Channel != "" || p.IsRolledBack {
		t.Fatalf("unselected platform changed %+v", p)
	}
	if _, err := action("rollout", 3000); !errors.Is(err, ErrPatchGroupNoChannel) {
		t.Fatalf("mixed promoted and unpromoted: %v", err)
	}
	alternate, err := s.CreateChannel(ctx, app.ID, "preview")
	require(err)
	_, err = s.ChangePatch(ctx, app.ID, PatchChange{Verified: verified, Action: "promote", PatchID: secondID, ChannelID: alternate.ID})
	require(err)
	for _, kind := range []string{"promote", "rollout", "rollback", "rollforward"} {
		if _, err := action(kind, 3000, "ios"); !errors.Is(err, ErrPatchGroupDiffer) {
			t.Fatalf("%s on diverged channels: %v", kind, err)
		}
	}
	initial := 10.0
	_, err = s.ChangePatch(ctx, app.ID, PatchChange{Verified: verified, Action: "promote", PatchID: secondID, ChannelID: channel.ID, RolloutRequest: RolloutRequest{Percentage: &initial}})
	require(err)
	_, err = s.ChangePatch(ctx, app.ID, PatchChange{Verified: verified, Action: "rollback", PatchID: secondID})
	require(err)
	if _, err := action("rollforward", 0, "ios"); !errors.Is(err, ErrPatchGroupDiffer) {
		t.Fatalf("diverged rollback: %v", err)
	}
	_, err = s.ChangePatch(ctx, app.ID, PatchChange{Verified: verified, Action: "rollforward", PatchID: secondID})
	require(err)
	// The first release can advance. The second would decrease, so the
	// transaction must undo the first update as well.
	high := 80.0
	_, err = s.ChangePatch(ctx, app.ID, PatchChange{Verified: verified, Action: "rollout", ChannelID: channel.ID, PatchID: secondID, RolloutRequest: RolloutRequest{Percentage: &high}})
	require(err)
	if _, err := action("rollout", 3000, "ios"); PatchActionCode(err) != "rollout_percentage_lower" {
		t.Fatalf("decrease: %v", err)
	}
	if p := patch(first, firstID); p.PatchRollout == nil || p.Percentage != 10 {
		t.Fatalf("first release changed after failed batch: %+v", p)
	}
	updated, err := action("rollout", 9067, "ios")
	require(err)
	if updated.BasisPoints != 9067 || updated.Channel != "stable" || patch(first, firstID).Percentage != 90.67 {
		t.Fatalf("rollout: %+v", updated)
	}
	oldVersion := "3.22.3"
	unpatched, err := s.CreateGroupedRelease(ctx, ReleaseRow{AppID: app.ID, Version: "new", FlutterRevision: "old", FlutterVersion: &oldVersion, SelectionProtocol: 1}, []string{"all"})
	require(err)
	active(unpatched, "ios")
	rolled, err := action("rollback", 0, "ios")
	require(err)
	if !slices.Equal(rolled.PatchIDs, promoted.PatchIDs) || rolled.IsRolledBack == nil || !*rolled.IsRolledBack || !patch(second, secondID).IsRolledBack {
		t.Fatalf("rollback: %+v", rolled)
	}
	if _, err := action("rollforward", 0, "ios"); !errors.Is(err, ErrPatchGroupUnpatched) {
		t.Fatalf("unpatched rollforward: %v", err)
	}
	require(s.RemovePatchGroupRelease(ctx, app.ID, "all", unpatched.ID))
	forward, err := action("rollforward", 0, "ios")
	require(err)
	if forward.IsRolledBack == nil || *forward.IsRolledBack || patch(first, firstID).IsRolledBack {
		t.Fatalf("rollforward: %+v", forward)
	}
	legacyID := createArtifact(unpatched, "ios", nil)
	_, err = s.ChangePatch(ctx, app.ID, PatchChange{Verified: verified, Action: "promote", PatchID: legacyID, ChannelID: channel.ID})
	require(err)
	_, err = s.AddPatchGroupReleases(ctx, app.ID, "all", []int{unpatched.ID}, nil)
	require(err)
	if _, err := action("rollback", 0, "ios"); PatchActionCode(err) != "patch_rollback_unsupported" || patch(first, firstID).IsRolledBack || patch(unpatched, legacyID).IsRolledBack {
		t.Fatalf("rollback must leave the entire group unchanged on Flutter 3.22.3: %v", err)
	}
	require(s.RemovePatchGroupRelease(ctx, app.ID, "all", unpatched.ID))
	for _, protocol := range []int{2, 3} {
		protected := release(fmt.Sprint(protocol), protocol, "all")
		active(protected, "ios")
		if _, err := action("rollback", 0, "ios"); !errors.Is(err, ErrSelectionProtocol) || patch(first, firstID).IsRolledBack {
			t.Fatalf("authority boundary v%d: %v", protocol, err)
		}
		require(s.RemovePatchGroupRelease(ctx, app.ID, "all", protected.ID))
	}
	for i := range 50 {
		release(fmt.Sprintf("capacity%d", i), 1, "full")
	}
	over := ReleaseRow{AppID: app.ID, Version: "over", FlutterRevision: "rev", SelectionProtocol: 1}
	if _, err := s.CreateGroupedRelease(ctx, over, []string{"full"}); !errors.Is(err, ErrPatchGroupLimit) {
		t.Fatalf("release cap: %v", err)
	}
	// A failed attach must roll back the namespace reservation too.
	_, err = s.CreateGroupedRelease(ctx, over, nil)
	require(err)
	require(s.SetAppArchived(ctx, app.ID, org, true))
	note := "archived"
	require(s.UpdateGroupedRelease(ctx, app.ID, first.ID, ReleaseUpdate{Notes: &note}))
	if err := s.UpdateGroupedRelease(ctx, app.ID, first.ID, ReleaseUpdate{Status: "active", Platform: "macos"}); !errors.Is(err, ErrAppArchived) {
		t.Fatalf("archived publication: %v", err)
	}
	_, err = action("rollback", 0, "ios")
	require(err)
	if _, err := action("rollforward", 0, "ios"); !errors.Is(err, ErrAppArchived) {
		t.Fatalf("archived app: %v", err)
	}
}
