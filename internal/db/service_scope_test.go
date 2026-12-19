package db

import (
	"context"
	"errors"
	"testing"

	"github.com/shorebird-server/internal/selection"
)

func TestServiceWriteScopeSQLite(t *testing.T) {
	store, err := NewSqliteStore(t.TempDir() + "/scope.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	testServiceWriteScope(t, store)
}

func TestServiceWriteScopePostgres(t *testing.T) {
	store, _, _ := postgresSchema(t)
	if _, err := store.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	testServiceWriteScope(t, store)
}

func testServiceWriteScope(t *testing.T, store Store) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	source, err := store.CreateOrganization(ctx, "Source", "team")
	must(err)
	dest, err := store.CreateOrganization(ctx, "Destination", "team")
	must(err)
	app, err := store.CreateApp(ctx, source, "Transfer")
	must(err)
	release, err := store.CreateRelease(ctx, app.ID, "legacy", "rev", nil, nil)
	must(err)
	must(store.UpdateReleasePlatformStatus(ctx, release.ID, "ios", "active", nil))
	patch, err := store.AllocatePatch(ctx, app.ID, PatchAllocation{ReleaseID: release.ID, Platform: "ios"})
	must(err)
	v2, err := store.CreateReleaseWithProtocol(ctx, app.ID, "v2", "rev", nil, nil, 2)
	must(err)
	v3, err := store.CreateReleaseWithProtocol(ctx, app.ID, "v3", "rev", nil, nil, 3)
	must(err)
	stale := WithServiceOrganization(ctx, source)
	must(store.UpdateAppOrganization(ctx, app.ID, source, dest))
	current := WithServiceOrganization(ctx, dest)

	// Run each operation first as the previous owner, then as the new owner.
	// Successful retries also check that failed writes didn't reserve names or keys.
	check := func(name string, write func(context.Context) error) {
		t.Helper()
		if err := write(stale); !errors.Is(err, ErrServiceOrganization) {
			t.Fatalf("%s with stale ownership returned %v", name, err)
		}
		if err := write(current); err != nil {
			t.Fatalf("%s with current ownership failed: %v", name, err)
		}
	}
	check("channel", func(c context.Context) error {
		_, err := store.CreateChannel(c, app.ID, "stable")
		return err
	})
	check("signing key", func(c context.Context) error {
		_, err := store.CreateAppSigningKey(c, app.ID, "public", "wrapped")
		return err
	})
	check("production", func(c context.Context) error {
		return store.SetReleasePlatformProduction(c, release.ID, "ios", "production")
	})
	check("grouped release", func(c context.Context) error {
		_, err := store.CreateGroupedRelease(c, ReleaseRow{AppID: app.ID, Version: "new", FlutterRevision: "rev", SelectionProtocol: 1}, []string{"all"})
		return err
	})
	check("release artifact", func(c context.Context) error {
		_, err := store.CreateReleaseArtifact(c, release.ID, "aarch64", "ios", "hash", "release-key", 1, false, nil)
		return err
	})
	var verified VerifiedPatchArtifacts
	check("patch artifact", func(c context.Context) error {
		a, err := store.CreatePatchArtifact(c, patch.ID, "aarch64", "ios", "hash", "patch-key", 1, nil, nil, nil)
		if err == nil {
			verified = VerifiedPatchArtifacts{a.ID: *a}
		}
		return err
	})
	check("group membership", func(c context.Context) error {
		_, err := store.AddPatchGroupReleases(c, app.ID, "all", []int{release.ID}, nil)
		return err
	})
	check("group promotion", func(c context.Context) error {
		_, err := store.ApplyPatchGroupAction(c, app.ID, "all", PatchGroupAction{Action: "promote", Channel: "stable", Verified: verified})
		return err
	})
	check("selection", func(c context.Context) error {
		return store.SelectionTransaction(c, v2.ID, func(_ *selection.State, catalog *SelectionCatalog) error {
			if c == stale {
				t.Fatal("stale service entered selection callback")
			}
			catalog.Statuses["ios"] = "draft"
			return nil
		})
	})
	check("authority", func(c context.Context) error {
		return store.AuthorityTransaction(c, v3.ID, func(tx *AuthorityTx) error {
			if c == stale {
				t.Fatal("stale service entered authority callback")
			}
			return tx.Exec("UPDATE releases SET notes='approved' WHERE id=$1", v3.ID)
		})
	})
	check("release deletion", func(c context.Context) error {
		return store.DeleteRelease(c, v2.ID)
	})
	if _, err := store.GetReleaseByID(ctx, v2.ID); !NoRow(err) {
		t.Fatalf("deleted release returned %v", err)
	}
}
