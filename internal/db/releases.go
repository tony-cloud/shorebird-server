package db

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/google/uuid"
	"github.com/shorebird-server/internal/selection"
)

func createGroupedRelease(ctx context.Context, store transactionStore, release ReleaseRow, groups []string) (*ReleaseRow, error) {
	var created *ReleaseRow
	err := store.withTx(ctx, func(tx selectionTx) error {
		if err := lockGroupApp(ctx, tx, release.AppID, true); err != nil {
			return err
		}
		var err error
		created, err = createReservedRelease(ctx, tx, release.AppID, release.Version, release.FlutterRevision, release.FlutterVersion, release.DisplayName, release.SelectionProtocol)
		if err != nil {
			return err
		}
		return attachReleaseGroups(ctx, tx, release.AppID, created.ID, groups)
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func attachReleaseGroups(ctx context.Context, tx selectionTx, appID uuid.UUID, releaseID int, groups []string) error {
	names := slices.Clone(groups)
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) > 10 {
		return ErrPatchGroupLimit
	}
	for _, name := range names {
		if err := attachGroup(ctx, tx, appID, name, []int{releaseID}); err != nil {
			return err
		}
	}
	return nil
}

type ReleaseUpdate struct {
	Notes            *string
	PatchGroups      []string
	Platform, Status string
	Metadata         map[string]any
	PublishSelection func(*selection.State, *SelectionCatalog) error
}

// Keep status, notes and membership in the same transaction as publication.
// Protocol 3 activation must go through the signed authority endpoint.
func updateGroupedRelease(ctx context.Context, store transactionStore, appID uuid.UUID, releaseID int, update ReleaseUpdate) error {
	return store.withTx(ctx, func(tx selectionTx) error {
		if err := lockGroupApp(ctx, tx, appID, update.Status == "active"); err != nil {
			return err
		}
		var protocol int
		err := tx.row(ctx, `UPDATE releases SET id=id WHERE app_id=$1 AND id=$2 RETURNING selection_protocol`, appID.String(), releaseID).Scan(&protocol)
		if NoRow(err) {
			return ErrPatchGroupRelease
		}
		if err != nil {
			return err
		}
		if protocol == 3 {
			return ErrSelectionProtocol
		}
		if err := attachReleaseGroups(ctx, tx, appID, releaseID, update.PatchGroups); err != nil {
			return err
		}
		if update.Notes != nil {
			if err := tx.exec(ctx, `UPDATE releases SET notes=$1,updated_at=CURRENT_TIMESTAMP WHERE id=$2`, *update.Notes, releaseID); err != nil {
				return err
			}
		}
		if update.Status == "" {
			return nil
		}
		if protocol == 2 {
			if update.PublishSelection == nil {
				return ErrSelectionProtocol
			}
			return selectionForLockedApp(ctx, tx, releaseID, update.PublishSelection)
		}
		metadata := "{}"
		if update.Metadata != nil {
			raw, err := json.Marshal(update.Metadata)
			if err != nil {
				return err
			}
			metadata = string(raw)
		}
		return tx.exec(ctx, `INSERT INTO release_platform_statuses(release_id,platform,status,metadata) VALUES($1,$2,$3,$4)
			ON CONFLICT(release_id,platform) DO UPDATE SET status=excluded.status,metadata=excluded.metadata,updated_at=CURRENT_TIMESTAMP`,
			releaseID, update.Platform, update.Status, metadata)
	})
}

func deleteRelease(ctx context.Context, store transactionStore, releaseID int) error {
	return store.withTx(ctx, func(tx selectionTx) error {
		if err := lockServiceReleaseApp(ctx, tx, releaseID); err != nil {
			return err
		}
		return tx.exec(ctx, `DELETE FROM releases WHERE id=$1`, releaseID)
	})
}
