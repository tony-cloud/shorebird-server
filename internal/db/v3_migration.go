package db

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
)

var oldCheck = regexp.MustCompile(`(?i)CHECK\s*\(\s*selection_protocol\s+IN\s*\(\s*1\s*,\s*2\s*\)\s*\)`)
var newCheck = regexp.MustCompile(`(?i)CHECK\s*\(\s*selection_protocol\s+IN\s*\(\s*1\s*,\s*2\s*,\s*3\s*\)\s*\)`)

func (s *SqliteStore) rebuildSQLite(ctx context.Context, migrate func(*sql.Conn) error) (err error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// SQLite requires foreign_keys to change outside the rebuild transaction.
	if _, err = conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return err
	}
	defer func() {
		if _, e := conn.ExecContext(context.WithoutCancel(ctx), "PRAGMA foreign_keys=ON"); err == nil {
			err = e
		}
	}()
	// Views and triggers on other tables continue to reference the final table
	// name while SQLite briefly has only the replacement table.
	var legacy int
	if err = conn.QueryRowContext(ctx, "PRAGMA legacy_alter_table").Scan(&legacy); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA legacy_alter_table=ON"); err != nil {
		return err
	}
	defer func() {
		if _, e := conn.ExecContext(context.WithoutCancel(ctx), fmt.Sprintf("PRAGMA legacy_alter_table=%d", legacy)); err == nil {
			err = e
		}
	}()
	if _, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		}
	}()
	if err = migrate(conn); err != nil {
		return err
	}
	rows, e := conn.QueryContext(ctx, "PRAGMA foreign_key_check")
	if e != nil {
		return e
	}
	bad := rows.Next()
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	if bad {
		return fmt.Errorf("migration failed foreign key check")
	}
	_, err = conn.ExecContext(ctx, "COMMIT")
	return err
}

func rebuildSQLiteTable(ctx context.Context, conn *sql.Conn, table, columns string) (err error) {
	temp := "v3_rebuild_" + table
	rows, e := conn.QueryContext(ctx, "SELECT sql FROM sqlite_schema WHERE tbl_name=? AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY type,name", table)
	if e != nil {
		return e
	}
	var restore []string
	for rows.Next() {
		var sql string
		if e = rows.Scan(&sql); e != nil {
			rows.Close()
			return e
		}
		restore = append(restore, sql)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	var seq sql.NullInt64
	if err = conn.QueryRowContext(ctx, "SELECT MAX(seq) FROM sqlite_sequence WHERE name=?", table).Scan(&seq); err != nil {
		return err
	}
	statements := []string{"CREATE TABLE " + temp + columns, "INSERT INTO " + temp + " SELECT * FROM " + table, "DROP TABLE " + table, "ALTER TABLE " + temp + " RENAME TO " + table}
	for _, stmt := range append(statements, restore...) {
		if _, err = conn.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if seq.Valid {
		if _, err = conn.ExecContext(ctx, "UPDATE sqlite_sequence SET seq=MAX(seq,?) WHERE name=?", seq.Int64, table); err != nil {
			return err
		}
	}
	return nil
}

func (s *SqliteStore) migrateV3(ctx context.Context) error {
	return s.rebuildSQLite(ctx, func(conn *sql.Conn) (err error) {
		var v3Objects int
		if err = conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name GLOB 'v3_*'").Scan(&v3Objects); err != nil {
			return err
		}
		if v3Objects == 0 {
			if err = archiveDeletedReleaseRows(ctx, conn); err != nil {
				return err
			}
		}
		for _, table := range []string{"releases", "release_namespace_reservations"} {
			var ddl string
			if err = conn.QueryRowContext(ctx, "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?", table).Scan(&ddl); err != nil {
				return err
			}
			if newCheck.MatchString(ddl) {
				continue
			}
			if !oldCheck.MatchString(ddl) {
				return fmt.Errorf("unrecognized %s protocol constraint", table)
			}
			start := strings.IndexByte(ddl, '(')
			if start < 0 {
				return fmt.Errorf("missing %s columns", table)
			}
			if err = rebuildSQLiteTable(ctx, conn, table, oldCheck.ReplaceAllString(ddl[start:], "CHECK(selection_protocol IN (1,2,3))")); err != nil {
				return err
			}
		}
		b, e := postgresMigrationFiles.ReadFile("migrations/006_selection_authority.sql")
		if e != nil {
			return e
		}
		_, tail, ok := strings.Cut(string(b), "-- Shared selection v3 tables")
		if !ok {
			return fmt.Errorf("missing v3 migration")
		}
		ddl, _, _ := strings.Cut(tail, "-- +goose Down")
		var exists int
		if err = conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='v3_authorities'").Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			if _, err = conn.ExecContext(ctx, ddl); err != nil {
				return err
			}
		}
		// Detect partially restored schemas even when their head table exists.
		for _, m := range regexp.MustCompile(`(?m)^CREATE (TABLE|INDEX) (v3_[a-z_]+)[^;]+;`).FindAllStringSubmatch(ddl, -1) {
			var actual string
			if err = conn.QueryRowContext(ctx, "SELECT sql FROM sqlite_schema WHERE name=? AND type=?", m[2], strings.ToLower(m[1])).Scan(&actual); err != nil {
				return err
			}
			if strings.TrimSpace(actual) != strings.TrimSuffix(m[0], ";") {
				return fmt.Errorf("unexpected selection schema for %s", m[2])
			}
		}

		return nil
	})
}
