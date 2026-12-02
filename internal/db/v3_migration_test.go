package db

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

func TestV3RebuildPreservesPopulatedSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prev.db")
	conn, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	ddl := `CREATE TABLE releases(id INTEGER PRIMARY KEY AUTOINCREMENT,app_id TEXT NOT NULL,version TEXT NOT NULL,flutter_revision TEXT NOT NULL,flutter_version TEXT,display_name TEXT,notes TEXT,created_at TEXT,updated_at TEXT,selection_protocol INTEGER NOT NULL DEFAULT 1 CHECK(selection_protocol IN (1,2)));
 CREATE TABLE release_namespace_reservations(app_id TEXT NOT NULL,version TEXT NOT NULL,selection_protocol INTEGER NOT NULL CHECK(selection_protocol IN (1,2)),PRIMARY KEY(app_id,version));
 CREATE TABLE archived_children(id INTEGER PRIMARY KEY,release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE);
 CREATE INDEX custom_release_version ON releases(version);
 CREATE TABLE release_audit(id INTEGER);
 CREATE VIEW view_release_ids AS SELECT id FROM releases;
 CREATE TRIGGER child_reads_parent AFTER UPDATE ON archived_children BEGIN INSERT INTO release_audit SELECT id FROM releases WHERE id=new.release_id; END;
 CREATE TRIGGER custom_release_audit AFTER UPDATE ON releases BEGIN INSERT INTO release_audit VALUES (new.id); END;
 INSERT INTO releases(id,app_id,version,flutter_revision,selection_protocol) VALUES(17,'app','old','rev',2),(20,'app','deleted','rev',1);
 DELETE FROM releases WHERE id=20;
 INSERT INTO release_namespace_reservations VALUES('app','old',2),('app','deleted',1);
 INSERT INTO archived_children VALUES(7,17);`
	if _, e = conn.Exec(ddl); e != nil {
		t.Fatal(e)
	}
	store := &SqliteStore{db: conn}
	conn.SetMaxOpenConns(1)
	defer conn.Close()
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if e = store.migrateV3(ctx); e != nil {
			t.Fatal(e)
		}
	}
	for q, n := range map[string]int{"SELECT COUNT(*) FROM archived_children WHERE id=7 AND release_id=17": 1, "SELECT COUNT(*) FROM releases WHERE id=17 AND selection_protocol=2": 1, "SELECT COUNT(*) FROM release_namespace_reservations": 2, "SELECT COUNT(*) FROM sqlite_schema WHERE name IN ('custom_release_version','custom_release_audit')": 2, "SELECT seq FROM sqlite_sequence WHERE name='releases'": 20, "SELECT id FROM view_release_ids": 17, "PRAGMA foreign_keys": 1} {
		var got int
		if e = conn.QueryRow(q).Scan(&got); e != nil || got != n {
			t.Fatalf("%s got %d, %v", q, got, e)
		}
	}
	if _, e = conn.Exec(`INSERT INTO releases(app_id,version,flutter_revision,selection_protocol) VALUES ('app','new','rev',3);INSERT INTO release_namespace_reservations VALUES ('app','new',3)`); e != nil {
		t.Fatal(e)
	}
	if _, e = conn.Exec(`INSERT INTO release_namespace_reservations VALUES ('app','invalid',4)`); e == nil {
		t.Fatal("accepted unknown protocol")
	}
}
func TestV3PrepopulatedPostgresMigration(t *testing.T) {
	store, conn, schema := postgresSchema(t)
	ctx := context.Background()
	if _, e := conn.Exec(ctx, "SET search_path TO "+schema); e != nil {
		t.Fatal(e)
	}
	m, e := PostgresMigrations()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = conn.Exec(ctx, `CREATE TABLE goose_db_version(id SERIAL PRIMARY KEY,version_id BIGINT NOT NULL,is_applied BOOLEAN NOT NULL,tstamp TIMESTAMP DEFAULT now())`); e != nil {
		t.Fatal(e)
	}
	for _, migration := range m {
		if migration.Version >= 6 {
			break
		}
		if _, e = conn.Exec(ctx, migration.Up); e != nil {
			t.Fatal(e)
		}
		if _, e = conn.Exec(ctx, `INSERT INTO goose_db_version(version_id,is_applied) VALUES($1,true)`, migration.Version); e != nil {
			t.Fatal(e)
		}
	}
	app := uuid.New()
	if _, e = conn.Exec(ctx, `INSERT INTO organizations(id,name,type) VALUES(7,'test','team')`); e != nil {
		t.Fatal(e)
	}
	if _, e = conn.Exec(ctx, `INSERT INTO apps(id,organization_id,display_name) VALUES ($1,7,'app')`, app); e != nil {
		t.Fatal(e)
	}
	if _, e = conn.Exec(ctx, `INSERT INTO releases(id,app_id,version,flutter_revision,selection_protocol) VALUES(44,$1,'previous','rev',2)`, app); e != nil {
		t.Fatal(e)
	}
	if _, e = conn.Exec(ctx, `INSERT INTO release_namespace_reservations VALUES($1,'previous',2)`, app); e != nil {
		t.Fatal(e)
	}
	if _, e = conn.Exec(ctx, `INSERT INTO patches(id,release_id,number) VALUES(80,44,1)`); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if _, e = store.Migrate(ctx); e != nil {
			t.Fatal(e)
		}
	}
	var id int
	if e = conn.QueryRow(ctx, `SELECT p.id FROM patches p JOIN releases r ON r.id=p.release_id WHERE r.id=44 AND r.selection_protocol=2`).Scan(&id); e != nil || id != 80 {
		t.Fatalf("child %d, %v", id, e)
	}
	if _, e = store.CreateReleaseWithProtocol(ctx, app, "new", "rev", nil, nil, 3); e != nil {
		t.Fatal(e)
	}
}

func TestV3LegacyDeletedReleaseArchive(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "recover", true: "unrelated_violation"}[corrupt], func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "historical.db")
			old, e := sql.Open("sqlite", path+"?_foreign_keys=on")
			if e != nil {
				t.Fatal(e)
			}
			old.SetMaxOpenConns(1)
			defer old.Close()
			var fk int
			if e = old.QueryRow("PRAGMA foreign_keys").Scan(&fk); e != nil || fk != 0 {
				t.Fatalf("old connection pragma %d: %v", fk, e)
			}
			_, e = old.Exec(`CREATE TABLE releases(id INTEGER PRIMARY KEY AUTOINCREMENT,app_id TEXT NOT NULL,version TEXT NOT NULL,flutter_revision TEXT NOT NULL,selection_protocol INTEGER NOT NULL DEFAULT 1 CHECK(selection_protocol IN (1,2)));
				CREATE TABLE release_namespace_reservations(app_id TEXT NOT NULL,version TEXT NOT NULL,selection_protocol INTEGER NOT NULL CHECK(selection_protocol IN (1,2)),PRIMARY KEY(app_id,version));
				CREATE TABLE artifact_storage_namespaces(storage_key TEXT PRIMARY KEY,selection_protected BOOLEAN NOT NULL);
				CREATE TABLE patches(id INTEGER PRIMARY KEY AUTOINCREMENT,release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE,number INTEGER NOT NULL,notes TEXT);
				CREATE TABLE patch_artifacts(id INTEGER PRIMARY KEY AUTOINCREMENT,patch_id INTEGER NOT NULL REFERENCES patches(id) ON DELETE CASCADE,storage_key TEXT NOT NULL, extra BLOB);
				CREATE TABLE channels(id INTEGER PRIMARY KEY,app_id TEXT NOT NULL);
				CREATE TABLE patch_channels(id INTEGER PRIMARY KEY,patch_id INTEGER NOT NULL REFERENCES patches(id) ON DELETE CASCADE,channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE);
				CREATE TABLE release_artifacts(id INTEGER PRIMARY KEY,release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE,storage_key TEXT NOT NULL);
				INSERT INTO releases VALUES (17,'app','live','rev',2),(26,'app','deleted','rev',2);
				INSERT INTO release_namespace_reservations SELECT app_id,version,selection_protocol FROM releases;
				INSERT INTO artifact_storage_namespaces VALUES ('deleted-key',1);
				INSERT INTO patches VALUES (34,17,1,'live'),(48,26,1,NULL);
				INSERT INTO patch_artifacts VALUES (72,48,'deleted-key',x'0001ff'),(73,34,'live-key','007');
				INSERT INTO channels VALUES(1,'app'); INSERT INTO patch_channels VALUES(9,48,1);
				INSERT INTO release_artifacts VALUES(81,26,'package-key');
				DELETE FROM releases WHERE id=26;`)
			if e != nil {
				t.Fatal(e)
			}
			if corrupt {
				if _, e = old.Exec("UPDATE patch_channels SET channel_id=999 WHERE id=9"); e != nil {
					t.Fatal(e)
				}
			}
			store := &SqliteStore{db: old}
			e = store.migrateV3(ctx)
			check := func(q string, want int) {
				t.Helper()
				var got int
				if e := old.QueryRow(q).Scan(&got); e != nil || got != want {
					t.Fatalf("%s got %d want %d: %v", q, got, want, e)
				}
			}
			if corrupt {
				if e == nil {
					t.Fatal("ignored unrelated channel violation")
				}
				check("SELECT COUNT(*) FROM patches WHERE id=48", 1)
				check("SELECT COUNT(*) FROM sqlite_schema WHERE name LIKE 'legacy_deleted_release_%' OR name='v3_authorities'", 0)
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if e = store.migrateV3(ctx); e != nil {
				t.Fatal(e)
			}
			for _, q := range []string{
				"SELECT COUNT(*) FROM legacy_deleted_release_archive_summary WHERE source_table='patch_artifacts' AND archive_table='legacy_deleted_release_patch_artifacts' AND row_count=1",
				"SELECT COUNT(*) FROM legacy_deleted_release_patches WHERE id=48 AND release_id=26 AND notes IS NULL",
				"SELECT COUNT(*) FROM legacy_deleted_release_patch_artifacts WHERE rowid=72 AND id=72 AND extra=x'0001ff' AND typeof(extra)='blob' AND storage_key='deleted-key'",
				"SELECT COUNT(*) FROM legacy_deleted_release_patch_channels WHERE id=9 AND patch_id=48 AND channel_id=1",
				"SELECT COUNT(*) FROM legacy_deleted_release_release_artifacts WHERE id=81 AND release_id=26",
				"SELECT COUNT(*) FROM patch_artifacts WHERE id=73 AND extra='007' AND typeof(extra)='text'",
				"SELECT COUNT(*) FROM release_namespace_reservations WHERE app_id='app' AND version='deleted' AND selection_protocol=2",
				"SELECT COUNT(*) FROM artifact_storage_namespaces WHERE storage_key='deleted-key' AND selection_protected",
				"SELECT COUNT(*) FROM sqlite_sequence WHERE name='patches' AND seq=48",
			} {
				check(q, 1)
			}
			check("SELECT COUNT(*) FROM pragma_foreign_key_check", 0)
			check("SELECT COUNT(*) FROM patches WHERE id=48", 0)
			if _, e = old.Exec("PRAGMA foreign_keys=OFF; INSERT INTO patches(id,release_id,number) VALUES (77,999,2)"); e != nil {
				t.Fatal(e)
			}
			if e = store.migrateV3(ctx); e == nil {
				t.Fatal("quarantined post-upgrade corruption")
			}
			check("SELECT COUNT(*) FROM patches WHERE id=77", 1)
		})
	}
}
