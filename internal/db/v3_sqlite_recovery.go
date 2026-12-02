package db

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
)

// Earlier SQLite connections did not enable cascades. Preserve rows left by a
// deleted release, including grandchildren whose orphaned patch still exists.
var legacyReleaseChildren = []string{"release_artifacts", "release_platform_statuses", "rolled_back_patches", "release_selection_states", "patches"}
var legacyPatchChildren = []string{"patch_artifacts", "patch_channels", "patch_target_devices"}

func archiveDeletedReleaseRows(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `SELECT f."table",f.rowid,f.parent,k."from",k."to",k.on_delete FROM pragma_foreign_key_check f
		LEFT JOIN pragma_foreign_key_list(f."table") k ON k.id=f.fkid`)
	if err != nil {
		return err
	}
	orphaned := false
	for rows.Next() {
		var table, parent, from, to, action string
		var id int64
		if err = rows.Scan(&table, &id, &parent, &from, &to, &action); err != nil {
			rows.Close()
			return err
		}
		if !slices.Contains(legacyReleaseChildren, table) || parent != "releases" || from != "release_id" || to != "id" || action != "CASCADE" {
			rows.Close()
			return fmt.Errorf("unrecognized SQLite foreign key violation in %s row %d referencing %s; repair the database before upgrading", table, id, parent)
		}
		orphaned = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil || !orphaned {
		return err
	}
	// Archive grandchildren while their original parent and release_id remain visible.
	for _, table := range append(slices.Clone(legacyPatchChildren), legacyReleaseChildren...) {
		var exists bool
		if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)`, table).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			continue
		}
		predicate := `release_id NOT IN (SELECT id FROM releases)`
		if slices.Contains(legacyPatchChildren, table) {
			predicate = `patch_id IN (SELECT id FROM patches WHERE release_id NOT IN (SELECT id FROM releases))`
		}
		if err = archiveSQLiteRows(ctx, conn, table, predicate); err != nil {
			return err
		}
	}
	return nil
}

func archiveSQLiteRows(ctx context.Context, conn *sql.Conn, table, predicate string) error {
	var count int64
	if err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE "+predicate).Scan(&count); err != nil || count == 0 {
		return err
	}
	var triggers bool
	if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='trigger' AND tbl_name=?)`, table).Scan(&triggers); err != nil {
		return err
	}
	if triggers {
		return fmt.Errorf("custom trigger on %s requires operator review before archiving its deleted-release rows", table)
	}
	rows, err := conn.QueryContext(ctx, `SELECT name FROM pragma_table_xinfo(?) ORDER BY cid`, table)
	if err != nil {
		return err
	}
	var columns, measured []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		if strings.EqualFold(name, "rowid") {
			rows.Close()
			return fmt.Errorf("shadowed rowid in %s", table)
		}
		column := `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
		columns = append(columns, column)
		measured = append(measured, column, "typeof("+column+")")
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	archive := "legacy_deleted_release_" + table
	fields := strings.Join(columns, ",")
	// No affinities or defaults: preserve each original SQLite storage class.
	for _, stmt := range []string{"CREATE TABLE " + archive + " (" + fields + ")", "INSERT INTO " + archive + " (rowid," + fields + ") SELECT rowid," + fields + " FROM " + table + " WHERE " + predicate} {
		if _, err = conn.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	projection := "rowid," + strings.Join(measured, ",")
	var exact bool
	err = conn.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM "+archive+")=? AND NOT EXISTS(SELECT "+projection+" FROM "+table+" WHERE "+predicate+" EXCEPT SELECT "+projection+" FROM "+archive+")", count).Scan(&exact)
	if err != nil {
		return err
	}
	if !exact {
		return fmt.Errorf("archive verification failed for %s", table)
	}
	result, err := conn.ExecContext(ctx, "DELETE FROM "+table+" WHERE rowid IN (SELECT rowid FROM "+archive+")")
	if err != nil {
		return err
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if removed != count {
		return fmt.Errorf("archive row count changed for %s", table)
	}
	_, err = conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS legacy_deleted_release_archive_summary(source_table TEXT PRIMARY KEY, archive_table TEXT UNIQUE NOT NULL, row_count INTEGER NOT NULL CHECK(row_count>0))`)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO legacy_deleted_release_archive_summary(source_table,archive_table,row_count) VALUES(?,?,?)`, table, archive, count)
	return err
}
