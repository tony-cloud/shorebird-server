package db

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestPatchLifecycleMigratesPopulatedSQLite(t *testing.T) {
	ctx := t.Context()
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	_, err = conn.ExecContext(ctx, `CREATE TABLE releases(id INTEGER PRIMARY KEY);
 CREATE TABLE patches(id INTEGER PRIMARY KEY AUTOINCREMENT, release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, number INTEGER NOT NULL, notes TEXT, created_at TEXT, UNIQUE(release_id, number));
 CREATE TABLE patch_artifacts(id INTEGER PRIMARY KEY, patch_id INTEGER REFERENCES patches(id) ON DELETE CASCADE, platform TEXT, arch TEXT);
 CREATE TABLE patch_channels(id INTEGER PRIMARY KEY, patch_id INTEGER REFERENCES patches(id) ON DELETE CASCADE);
 CREATE INDEX custom_patch_index ON patches(notes);
 CREATE VIEW custom_patch_view AS SELECT id FROM patches;
 CREATE TRIGGER custom_patch_trigger AFTER UPDATE ON patches BEGIN SELECT new.id; END;
 INSERT INTO releases(id) VALUES(1);
 INSERT INTO patches(id,release_id,number,notes) VALUES(12,1,1,'kept'),(77,1,2,'deleted');
 DELETE FROM patches WHERE id=77;
 INSERT INTO patch_artifacts VALUES(3,12,'ios','aarch64');
 INSERT INTO patch_channels VALUES(4,12);`)
	if err != nil {
		t.Fatal(err)
	}
	store := &SqliteStore{db: conn}
	for range 2 {
		if err = store.migratePatchLifecycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for q, want := range map[string]int{
		"SELECT COUNT(*) FROM patches WHERE id=12 AND notes='kept' AND platform='' AND NOT rolled_back":  1,
		"SELECT COUNT(*) FROM patch_artifacts WHERE patch_id=12":                                         1,
		"SELECT COUNT(*) FROM patch_channels WHERE patch_id=12 AND rollout IS NULL":                      1,
		"SELECT COUNT(*) FROM sqlite_schema WHERE name IN ('custom_patch_index','custom_patch_trigger')": 2,
		"SELECT id FROM custom_patch_view":                                                               12,
		"SELECT seq FROM sqlite_sequence WHERE name='patches'":                                           77,
		"SELECT COUNT(*) FROM pragma_foreign_key_check":                                                  0,
		"PRAGMA foreign_keys": 1,
	} {
		var got int
		if e := conn.QueryRowContext(ctx, q).Scan(&got); e != nil || got != want {
			t.Fatalf("%s: got %d want %d: %v", q, got, want, e)
		}
	}
	if _, err = conn.ExecContext(ctx, `INSERT INTO patches(release_id,number,platform) VALUES(1,2,'ios'),(1,2,'android')`); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ExecContext(ctx, `INSERT INTO patches(release_id,number,platform) VALUES(1,2,'ios')`); err == nil {
		t.Fatal("accepted duplicate platform")
	}
}
