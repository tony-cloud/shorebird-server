package db

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
)

func (s *SqliteStore) migratePatchLifecycle(ctx context.Context) error {
	return s.rebuildSQLite(ctx, func(conn *sql.Conn) error {
		var installed bool
		if err := conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_table_info('patches') WHERE name='platform')").Scan(&installed); err != nil || installed {
			return err
		}
		if _, err := conn.ExecContext(ctx, "ALTER TABLE patches ADD COLUMN platform TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
		var ddl string
		if err := conn.QueryRowContext(ctx, "SELECT sql FROM sqlite_schema WHERE name='patches' AND type='table'").Scan(&ddl); err != nil {
			return err
		}
		old := regexp.MustCompile(`(?i)UNIQUE\s*\(\s*release_id\s*,\s*number\s*\)`)
		if !old.MatchString(ddl) {
			return fmt.Errorf("unrecognized patches number constraint")
		}
		columns := old.ReplaceAllString(ddl[strings.IndexByte(ddl, '('):], "UNIQUE(release_id,number,platform)")
		if err := rebuildSQLiteTable(ctx, conn, "patches", columns); err != nil {
			return err
		}
		b, err := postgresMigrationFiles.ReadFile("migrations/008_patch_lifecycle.sql")
		if err != nil {
			return err
		}
		_, shared, ok := strings.Cut(string(b), "-- Shared patch lifecycle columns")
		if !ok {
			return fmt.Errorf("missing patch lifecycle columns")
		}
		shared, _, _ = strings.Cut(shared, "-- +goose Down")
		_, err = conn.ExecContext(ctx, shared)
		return err
	})
}
