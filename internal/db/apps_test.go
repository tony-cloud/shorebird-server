package db

import (
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestAppControlsSQLite(t *testing.T) {
	store, err := NewSqliteStore(t.TempDir() + "/apps.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	testAppControls(t, store)
	if err := store.migrateAppControls(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestAppControlsPostgres(t *testing.T) {
	store, _, _ := postgresSchema(t)
	if _, err := store.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	testAppControls(t, store)
}

func testAppControls(t *testing.T, store Store) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	org, err := store.CreateOrganization(ctx, "Organization", "team")
	must(err)
	app, err := store.CreateApp(ctx, org, "Example")
	must(err)
	release, err := store.CreateRelease(ctx, app.ID, "1.0", "rev", nil, nil)
	must(err)
	if !NoRow(store.SetReleasePlatformProduction(ctx, release.ID, "ios", "production")) {
		t.Fatal("accepted missing platform")
	}
	_, err = store.CreateReleaseArtifact(ctx, release.ID, "aarch64", "ios", "hash", "artifact", 1, false, nil)
	must(err)
	must(store.UpdateReleasePlatformStatus(ctx, release.ID, "android", "active", nil))
	must(store.SetReleasePlatformProduction(ctx, release.ID, "ios", "production"))
	must(store.UpdateReleasePlatformStatus(ctx, release.ID, "ios", "inactive", nil))
	must(store.RenameApp(ctx, app.ID, org, "Updated"))
	must(store.SetAppArchived(ctx, app.ID, org, true))
	archived, err := store.GetAppByID(ctx, app.ID)
	must(err)
	if !archived.ArchivedAt.Valid || archived.CrashReportingEnabled || archived.DisplayName != "Updated" {
		t.Fatalf("unexpected archive state: %+v", archived)
	}
	if !NoRow(store.SetAppArchived(ctx, app.ID, org+1, false)) || !NoRow(store.RenameApp(ctx, app.ID, org+1, "Wrong organization")) {
		t.Fatal("stale organization was allowed to update app")
	}
	must(store.SetAppArchived(ctx, app.ID, org, false))
	settings, err := store.GetReleaseProduction(ctx, release.ID)
	must(err)
	if len(settings) != 2 || settings["ios"] != "production" || settings["android"] != "automatic" {
		t.Fatalf("production settings: %v", settings)
	}
	platforms, err := store.AppPlatforms(ctx, []uuid.UUID{app.ID, uuid.New()})
	must(err)
	if len(platforms) != 1 || !slices.Equal(platforms[app.ID], []string{"ios"}) {
		t.Fatalf("shipped platforms: %v", platforms)
	}
	must(store.SetReleasePlatformProduction(ctx, release.ID, "ios", "automatic"))
	settings, err = store.GetReleaseProduction(ctx, release.ID)
	must(err)
	if settings["ios"] != "automatic" {
		t.Fatalf("production reset failed: %v", settings)
	}

	first, err := store.CreateOrganization(ctx, "First destination", "team")
	must(err)
	second, err := store.CreateOrganization(ctx, "Second destination", "team")
	must(err)
	must(store.UpdateAppOrganization(ctx, app.ID, org, first))
	if err := store.UpdateAppOrganization(ctx, app.ID, org, second); !NoRow(err) {
		t.Fatalf("expected no row for stale transfer, got %v", err)
	}
	transferred, err := store.GetAppByID(ctx, app.ID)
	must(err)
	if transferred.OrganizationID != first {
		t.Fatalf("stale transfer changed organization from %d to %d", first, transferred.OrganizationID)
	}
}
