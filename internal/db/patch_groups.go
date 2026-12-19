package db

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/shorebird-server/internal/selection"
)

const sqlitePatchGroupsSchema = `
CREATE TABLE IF NOT EXISTS patch_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (app_id, name),
    UNIQUE (app_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS releases_app_id_id ON releases (app_id, id);
CREATE TABLE IF NOT EXISTS patch_group_releases (
    app_id TEXT NOT NULL,
    group_id INTEGER NOT NULL,
    release_id INTEGER NOT NULL,
    PRIMARY KEY (group_id, release_id),
    FOREIGN KEY (app_id, group_id) REFERENCES patch_groups (app_id, id) ON DELETE CASCADE,
    FOREIGN KEY (app_id, release_id) REFERENCES releases (app_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS patch_group_releases_release ON patch_group_releases (release_id);
`

type PatchGroupStore interface {
	AddPatchGroupReleases(ctx context.Context, appID uuid.UUID, name string, ids []int, versions []string) (PatchGroupRow, error)
	RemovePatchGroupRelease(ctx context.Context, appID uuid.UUID, name string, releaseID int) error
	GetPatchGroups(ctx context.Context, appID uuid.UUID, name string, before, limit int) ([]PatchGroupRow, error)
	ReleaseGroupNames(ctx context.Context, appID uuid.UUID) (map[int][]string, error)
	CreateGroupedRelease(ctx context.Context, release ReleaseRow, groups []string) (*ReleaseRow, error)
	UpdateGroupedRelease(ctx context.Context, appID uuid.UUID, releaseID int, update ReleaseUpdate) error
	ApplyPatchGroupAction(ctx context.Context, appID uuid.UUID, name string, action PatchGroupAction) (*PatchGroupResult, error)
}

type PatchGroupRow struct {
	ID        int
	AppID     uuid.UUID
	Name      string
	CreatedAt ShorebirdTime
	Releases  []ReleaseRow
}

var (
	ErrPatchGroupName      = errors.New("invalid_patch_group_name")
	ErrPatchGroupLimit     = errors.New("patch_group_limit_exceeded")
	ErrPatchGroupNotFound  = errors.New("patch_group_not_found")
	ErrPatchGroupRelease   = errors.New("release_not_found")
	ErrPatchGroupMember    = errors.New("patch_group_member_not_found")
	ErrPatchGroupEmpty     = errors.New("patch_group_empty")
	ErrPatchGroupUnpatched = errors.New("patch_group_release_unpatched")
	ErrPatchGroupDiffer    = errors.New("patch_group_members_differ")
	ErrPatchGroupNoChannel = errors.New("patch_group_not_on_channel")
)

func ValidPatchGroupName(name string) bool {
	return selection.Text(name, selection.MaxJSON) && strings.TrimSpace(name) != "" && name != "." && name != ".." && !strings.ContainsAny(name, `/\`)
}

// Serialize membership changes and lifecycle actions before checking caps or
// selecting patches. SQLite needs a write before the transaction's first read.
func lockGroupApp(ctx context.Context, tx selectionTx, appID uuid.UUID, publishing bool) error {
	if err := tx.exec(ctx, `UPDATE apps SET id=id WHERE id=$1`, appID.String()); err != nil {
		return err
	}
	var archived bool
	if err := tx.row(ctx, `SELECT archived_at IS NOT NULL FROM apps WHERE id=$1`, appID.String()).Scan(&archived); err != nil {
		return err
	}
	if archived && publishing {
		return ErrAppArchived
	}
	return nil
}

func groupID(ctx context.Context, tx selectionTx, appID uuid.UUID, name string) (int, error) {
	var id int
	err := tx.row(ctx, `SELECT id FROM patch_groups WHERE app_id=$1 AND name=$2`, appID.String(), name).Scan(&id)
	if NoRow(err) {
		return 0, ErrPatchGroupNotFound
	}
	return id, err
}

func attachGroup(ctx context.Context, tx selectionTx, appID uuid.UUID, name string, releaseIDs []int) error {
	if !ValidPatchGroupName(name) {
		return ErrPatchGroupName
	}
	if err := tx.exec(ctx, `INSERT INTO patch_groups(app_id,name) VALUES($1,$2) ON CONFLICT(app_id,name) DO NOTHING`, appID.String(), name); err != nil {
		return err
	}
	id, err := groupID(ctx, tx, appID, name)
	if err != nil {
		return err
	}
	for _, rid := range releaseIDs {
		if err := tx.exec(ctx, `INSERT INTO patch_group_releases(app_id,group_id,release_id)
			VALUES($1,$2,$3) ON CONFLICT(group_id,release_id) DO NOTHING`, appID.String(), id, rid); err != nil {
			return err
		}
		var count int
		if err := tx.row(ctx, `SELECT COUNT(*) FROM patch_group_releases WHERE release_id=$1`, rid).Scan(&count); err != nil {
			return err
		}
		if count > 10 {
			return ErrPatchGroupLimit
		}
	}
	var count int
	if err := tx.row(ctx, `SELECT COUNT(*) FROM patch_group_releases WHERE group_id=$1`, id).Scan(&count); err != nil {
		return err
	}
	if count > 50 {
		return ErrPatchGroupLimit
	}
	return nil
}

func addPatchGroupReleases(ctx context.Context, store transactionStore, appID uuid.UUID, name string, ids []int, versions []string) (PatchGroupRow, error) {
	ids = slices.Clone(ids)
	versions = slices.Clone(versions)
	slices.Sort(ids)
	slices.Sort(versions)
	ids = slices.Compact(ids)
	versions = slices.Compact(versions)
	if len(ids) > 50 || len(versions) > 50 {
		return PatchGroupRow{}, ErrPatchGroupLimit
	}
	var group PatchGroupRow
	err := store.withTx(ctx, func(tx selectionTx) error {
		if err := lockGroupApp(ctx, tx, appID, false); err != nil {
			return err
		}
		var members []int
		for _, id := range ids {
			var rid int
			err := tx.row(ctx, `SELECT id FROM releases WHERE app_id=$1 AND id=$2`, appID.String(), id).Scan(&rid)
			if NoRow(err) {
				return ErrPatchGroupRelease
			}
			if err != nil {
				return err
			}
			members = append(members, rid)
		}
		for _, version := range versions {
			var rid int
			err := tx.row(ctx, `SELECT id FROM releases WHERE app_id=$1 AND version=$2`, appID.String(), version).Scan(&rid)
			if NoRow(err) {
				return ErrPatchGroupRelease
			}
			if err != nil {
				return err
			}
			members = append(members, rid)
		}
		slices.Sort(members)
		members = slices.Compact(members)
		if len(members) == 0 {
			return ErrPatchGroupRelease
		}
		if len(members) > 50 {
			return ErrPatchGroupLimit
		}
		if err := attachGroup(ctx, tx, appID, name, members); err != nil {
			return err
		}
		groups, err := readPatchGroups(ctx, tx, appID, name, 0, 1)
		if err != nil {
			return err
		}
		group = groups[0]
		return nil
	})
	return group, err
}

func removePatchGroupRelease(ctx context.Context, store transactionStore, appID uuid.UUID, name string, releaseID int) error {
	return store.withTx(ctx, func(tx selectionTx) error {
		if err := lockGroupApp(ctx, tx, appID, false); err != nil {
			return err
		}
		var id int
		err := tx.row(ctx, `DELETE FROM patch_group_releases WHERE app_id=$1 AND group_id=(
			SELECT id FROM patch_groups WHERE app_id=$1 AND name=$2) AND release_id=$3 RETURNING release_id`, appID.String(), name, releaseID).Scan(&id)
		if NoRow(err) {
			return ErrPatchGroupMember
		}
		return err
	})
}

func getPatchGroups(ctx context.Context, store transactionStore, appID uuid.UUID, name string, before, limit int) ([]PatchGroupRow, error) {
	var groups []PatchGroupRow
	err := store.withTx(ctx, func(tx selectionTx) error {
		var err error
		groups, err = readPatchGroups(ctx, tx, appID, name, before, limit)
		return err
	})
	return groups, err
}

func readPatchGroups(ctx context.Context, tx selectionTx, appID uuid.UUID, name string, before, limit int) ([]PatchGroupRow, error) {
	rows, err := tx.rows(ctx, `SELECT id,name,created_at FROM patch_groups WHERE app_id=$1
		AND ($2='' OR name=$2) AND ($3=0 OR id<$3) ORDER BY id DESC LIMIT $4`, appID.String(), name, before, limit)
	if err != nil {
		return nil, err
	}
	var groups []PatchGroupRow
	for rows.Next() {
		g := PatchGroupRow{AppID: appID}
		if err := rows.Scan(&g.ID, &g.Name, &g.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		groups = append(groups, g)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if name != "" && len(groups) == 0 {
		return nil, ErrPatchGroupNotFound
	}
	for i := range groups {
		rows, err := tx.rows(ctx, `SELECT r.id,r.version,r.flutter_revision,r.flutter_version,r.display_name,r.notes,
			r.created_at,r.updated_at,r.selection_protocol FROM releases r
			JOIN patch_group_releases m ON r.id=m.release_id AND r.app_id=m.app_id
			WHERE m.app_id=$1 AND m.group_id=$2 ORDER BY r.id DESC`, appID.String(), groups[i].ID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			r := ReleaseRow{AppID: appID}
			if err := rows.Scan(&r.ID, &r.Version, &r.FlutterRevision, &r.FlutterVersion, &r.DisplayName, &r.Notes, &r.CreatedAt, &r.UpdatedAt, &r.SelectionProtocol); err != nil {
				rows.Close()
				return nil, err
			}
			groups[i].Releases = append(groups[i].Releases, r)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return groups, nil
}

func releaseGroupNames(ctx context.Context, store transactionStore, appID uuid.UUID) (map[int][]string, error) {
	names := make(map[int][]string)
	err := store.withTx(ctx, func(tx selectionTx) error {
		rows, err := tx.rows(ctx, `SELECT m.release_id,g.name FROM patch_groups g
			JOIN patch_group_releases m ON g.id=m.group_id AND g.app_id=m.app_id WHERE g.app_id=$1`, appID.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var releaseID int
			var name string
			if err := rows.Scan(&releaseID, &name); err != nil {
				return err
			}
			names[releaseID] = append(names[releaseID], name)
		}
		return rows.Err()
	})
	for _, groups := range names {
		slices.Sort(groups)
	}
	return names, err
}

func (s *SqliteStore) migratePatchGroups(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, sqlitePatchGroupsSchema)
	return err
}

func (store *SqliteStore) AddPatchGroupReleases(ctx context.Context, appID uuid.UUID, name string, ids []int, versions []string) (PatchGroupRow, error) {
	return addPatchGroupReleases(ctx, store, appID, name, ids, versions)
}

func (store *PgStore) AddPatchGroupReleases(ctx context.Context, appID uuid.UUID, name string, ids []int, versions []string) (PatchGroupRow, error) {
	return addPatchGroupReleases(ctx, store, appID, name, ids, versions)
}

func (store *SqliteStore) RemovePatchGroupRelease(ctx context.Context, appID uuid.UUID, name string, releaseID int) error {
	return removePatchGroupRelease(ctx, store, appID, name, releaseID)
}

func (store *PgStore) RemovePatchGroupRelease(ctx context.Context, appID uuid.UUID, name string, releaseID int) error {
	return removePatchGroupRelease(ctx, store, appID, name, releaseID)
}

func (store *SqliteStore) GetPatchGroups(ctx context.Context, appID uuid.UUID, name string, before, limit int) ([]PatchGroupRow, error) {
	return getPatchGroups(ctx, store, appID, name, before, limit)
}

func (store *PgStore) GetPatchGroups(ctx context.Context, appID uuid.UUID, name string, before, limit int) ([]PatchGroupRow, error) {
	return getPatchGroups(ctx, store, appID, name, before, limit)
}

func (store *SqliteStore) ReleaseGroupNames(ctx context.Context, appID uuid.UUID) (map[int][]string, error) {
	return releaseGroupNames(ctx, store, appID)
}

func (store *PgStore) ReleaseGroupNames(ctx context.Context, appID uuid.UUID) (map[int][]string, error) {
	return releaseGroupNames(ctx, store, appID)
}

func (store *SqliteStore) CreateGroupedRelease(ctx context.Context, release ReleaseRow, groups []string) (*ReleaseRow, error) {
	return createGroupedRelease(ctx, store, release, groups)
}

func (store *PgStore) CreateGroupedRelease(ctx context.Context, release ReleaseRow, groups []string) (*ReleaseRow, error) {
	return createGroupedRelease(ctx, store, release, groups)
}

func (store *SqliteStore) UpdateGroupedRelease(ctx context.Context, appID uuid.UUID, releaseID int, update ReleaseUpdate) error {
	return updateGroupedRelease(ctx, store, appID, releaseID, update)
}

func (store *PgStore) UpdateGroupedRelease(ctx context.Context, appID uuid.UUID, releaseID int, update ReleaseUpdate) error {
	return updateGroupedRelease(ctx, store, appID, releaseID, update)
}

func (store *SqliteStore) ApplyPatchGroupAction(ctx context.Context, appID uuid.UUID, name string, action PatchGroupAction) (*PatchGroupResult, error) {
	return applyPatchGroupAction(ctx, store, appID, name, action)
}

func (store *PgStore) ApplyPatchGroupAction(ctx context.Context, appID uuid.UUID, name string, action PatchGroupAction) (*PatchGroupResult, error) {
	return applyPatchGroupAction(ctx, store, appID, name, action)
}
