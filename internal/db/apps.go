package db

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

var ErrAppArchived = errors.New("app is archived")

type AppControlsStore interface {
	RenameApp(ctx context.Context, appID uuid.UUID, orgID int, name string) error
	AppPlatforms(ctx context.Context, apps []uuid.UUID) (map[uuid.UUID][]string, error)
	SetAppArchived(ctx context.Context, appID uuid.UUID, orgID int, archived bool) error
	GetReleaseProduction(ctx context.Context, releaseID int) (map[string]string, error)
	SetReleasePlatformProduction(ctx context.Context, releaseID int, platform, setting string) error
}

func (s *SqliteStore) migrateAppControls(ctx context.Context) error {
	for _, stmt := range []string{
		`ALTER TABLE apps ADD COLUMN archived_at TEXT`,
		`ALTER TABLE apps ADD COLUMN crash_reporting_enabled BOOLEAN NOT NULL DEFAULT FALSE`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS release_production_settings (
		release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
		platform TEXT NOT NULL CHECK (platform IN ('ios', 'android')),
		setting TEXT NOT NULL CHECK (setting IN ('automatic', 'production', 'not_production')),
		PRIMARY KEY (release_id, platform)
	)`)
	return err
}

func (s *SqliteStore) SetAppArchived(ctx context.Context, appID uuid.UUID, orgID int, archived bool) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		return setAppArchived(ctx, tx, appID, orgID, archived, rfcNow())
	})
}

func (s *PgStore) SetAppArchived(ctx context.Context, appID uuid.UUID, orgID int, archived bool) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		return setAppArchived(ctx, tx, appID, orgID, archived, time.Now().UTC())
	})
}

// A repeated transition preserves both timestamps. Include the authorized
// organization in the update in case the app was transferred concurrently.
func setAppArchived(ctx context.Context, tx selectionTx, appID uuid.UUID, orgID int, archived bool, now any) error {
	query := `UPDATE apps SET updated_at=$1, archived_at=NULL
		WHERE id=$2 AND organization_id=$3 AND archived_at IS NOT NULL RETURNING 1`
	if archived {
		query = `UPDATE apps SET updated_at=$1, archived_at=$1
			WHERE id=$2 AND organization_id=$3 AND archived_at IS NULL RETURNING 1`
	}
	var found int
	err := tx.row(ctx, query, now, appID.String(), orgID).Scan(&found)
	if NoRow(err) {
		return tx.row(ctx, `SELECT 1 FROM apps WHERE id=$1 AND organization_id=$2`, appID.String(), orgID).Scan(&found)
	}
	return err
}

func (s *SqliteStore) GetReleaseProduction(ctx context.Context, releaseID int) (map[string]string, error) {
	settings := make(map[string]string)
	err := s.withTx(ctx, func(tx selectionTx) error {
		return getReleaseProduction(ctx, tx, releaseID, settings)
	})
	return settings, err
}

func (s *PgStore) GetReleaseProduction(ctx context.Context, releaseID int) (map[string]string, error) {
	settings := make(map[string]string)
	err := s.withTx(ctx, func(tx selectionTx) error {
		return getReleaseProduction(ctx, tx, releaseID, settings)
	})
	return settings, err
}

// Match the platforms returned by the release listing, including drafts
// whose first artifact was uploaded before a status was set.
const releasePlatformsSQL = `SELECT platform FROM release_platform_statuses WHERE release_id=$1
	UNION SELECT platform FROM release_artifacts WHERE release_id=$1`

func getReleaseProduction(ctx context.Context, tx selectionTx, releaseID int, settings map[string]string) error {
	rows, err := tx.rows(ctx, `SELECT p.platform, COALESCE(s.setting, 'automatic')
		FROM (`+releasePlatformsSQL+`) AS p
		LEFT JOIN release_production_settings s ON s.release_id=$1 AND s.platform=p.platform
		WHERE p.platform IN ('ios','android')`, releaseID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var platform, setting string
		if err := rows.Scan(&platform, &setting); err != nil {
			return err
		}
		settings[platform] = setting
	}
	return rows.Err()
}

func (s *SqliteStore) SetReleasePlatformProduction(ctx context.Context, releaseID int, platform, setting string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		return setReleasePlatformProduction(ctx, tx, releaseID, platform, setting)
	})
}

func (s *PgStore) SetReleasePlatformProduction(ctx context.Context, releaseID int, platform, setting string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		return setReleasePlatformProduction(ctx, tx, releaseID, platform, setting)
	})
}

func setReleasePlatformProduction(ctx context.Context, tx selectionTx, releaseID int, platform, setting string) error {
	if err := lockServiceReleaseApp(ctx, tx, releaseID); err != nil {
		return err
	}
	var updated int
	return tx.row(ctx, `INSERT INTO release_production_settings(release_id, platform, setting)
		SELECT $1, $2, $3 WHERE $2 IN (`+releasePlatformsSQL+`)
		ON CONFLICT(release_id, platform) DO UPDATE SET setting=excluded.setting
		RETURNING 1`, releaseID, platform, setting).Scan(&updated)
}

const renameAppSQL = `UPDATE apps SET display_name=$1, updated_at=$2 WHERE id=$3 AND organization_id=$4 RETURNING 1`

func (s *SqliteStore) RenameApp(ctx context.Context, appID uuid.UUID, orgID int, name string) error {
	var found int
	return s.db.QueryRowContext(ctx, renameAppSQL, name, rfcNow(), appID.String(), orgID).Scan(&found)
}

func (s *PgStore) RenameApp(ctx context.Context, appID uuid.UUID, orgID int, name string) error {
	var found int
	return s.queryRow(ctx, renameAppSQL, name, time.Now().UTC(), appID, orgID).Scan(&found)
}

func (s *SqliteStore) AppPlatforms(ctx context.Context, apps []uuid.UUID) (map[uuid.UUID][]string, error) {
	return appPlatforms(ctx, s, apps)
}

func (s *PgStore) AppPlatforms(ctx context.Context, apps []uuid.UUID) (map[uuid.UUID][]string, error) {
	return appPlatforms(ctx, s, apps)
}

func appPlatforms(ctx context.Context, store transactionStore, apps []uuid.UUID) (map[uuid.UUID][]string, error) {
	result := make(map[uuid.UUID][]string)
	// Limit bind parameters even for clients requesting an unpaginated list.
	for batch := range slices.Chunk(apps, 500) {
		args := make([]any, len(batch))
		params := make([]string, len(batch))
		for i, id := range batch {
			args[i] = id.String()
			params[i] = "$" + strconv.Itoa(i+1)
		}
		err := store.withTx(ctx, func(tx selectionTx) error {
			rows, err := tx.rows(ctx, `SELECT DISTINCT r.app_id, a.platform
				FROM releases r JOIN release_artifacts a ON a.release_id=r.id
				WHERE r.app_id IN (`+strings.Join(params, ",")+`)
				AND a.platform IN ('android','ios','linux','macos','windows')
				ORDER BY r.app_id, a.platform`, args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id uuid.UUID
				var platform string
				if err := rows.Scan(&id, &platform); err != nil {
					return err
				}
				result[id] = append(result[id], platform)
			}
			return rows.Err()
		})
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

func createChannel(ctx context.Context, store transactionStore, appID uuid.UUID, name string) (*ChannelRow, error) {
	row := &ChannelRow{AppID: appID, Name: name}
	err := withAppWrite(ctx, store, appID, func(tx selectionTx) error {
		return tx.row(ctx, `INSERT INTO channels (app_id, name) VALUES ($1, $2) RETURNING id, created_at`,
			appID.String(), name).Scan(&row.ID, &row.CreatedAt)
	})
	if err != nil {
		return nil, err
	}
	return row, nil
}

func createAppSigningKey(ctx context.Context, store transactionStore, appID uuid.UUID, publicKeyPEM, wrappedPrivateKey string) (*SigningKeyRow, error) {
	row := &SigningKeyRow{AppID: appID}
	err := withAppWrite(ctx, store, appID, func(tx selectionTx) error {
		if err := tx.exec(ctx, `INSERT INTO managed_signing_keys (app_id, public_key_pem, wrapped_private_key)
			VALUES ($1,$2,$3) ON CONFLICT(app_id) DO NOTHING`, appID.String(), publicKeyPEM, wrappedPrivateKey); err != nil {
			return err
		}
		return tx.row(ctx, `SELECT id, public_key_pem, wrapped_private_key FROM managed_signing_keys WHERE app_id=$1`,
			appID.String()).Scan(&row.ID, &row.PublicKeyPEM, &row.WrappedPrivateKey)
	})
	if err != nil {
		return nil, err
	}
	return row, nil
}
