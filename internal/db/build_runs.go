package db

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrRunMissing    = errors.New("build_run_not_found")
	ErrRunRelease    = errors.New("build_run_release_not_found")
	ErrRunPatch      = errors.New("build_run_patch_not_found")
	ErrRunIneligible = errors.New("build_run_not_linkable")
	ErrRunLinked     = errors.New("build_run_already_linked")
	ErrRunPlatform   = errors.New("build_run_platform_mismatch")
)

type BuildRun struct {
	RunID          string                     `json:"run_id"`
	Command        string                     `json:"command"`
	Platform       string                     `json:"platform"`
	Outcome        string                     `json:"outcome"`
	Reason         string                     `json:"reason,omitempty"`
	ReleaseID      *int                       `json:"release_id,omitempty"`
	PatchID        *int                       `json:"patch_id,omitempty"`
	StartedAt      time.Time                  `json:"started_at"`
	Duration       *int64                     `json:"duration_ms"`
	DryRun         *bool                      `json:"dry_run"`
	Metadata       map[string]json.RawMessage `json:"metadata,omitempty"`
	Flags          *BuildFlags                `json:"build_flags,omitempty"`
	Artifacts      []RunArtifact              `json:"artifacts,omitempty"`
	ShareDebugInfo bool                       `json:"share_debug_info,omitempty"`
}
type BuildFlags struct {
	Count   *int              `json:"dart_define_count"`
	Defines map[string]string `json:"dart_defines"`
	Target  *string           `json:"target,omitempty"`
}
type RunArtifact struct {
	Kind string `json:"kind"`
	Size int64  `json:"size_bytes"`
}
type RunRecord struct {
	ID int64 `json:"id"`
	BuildRun
	Uploaded bool    `json:"uploaded"`
	SharedBy *string `json:"shared_by,omitempty"`
}

func (s *BuildAssets) RecordRun(ctx context.Context, app uuid.UUID, org, actor int, run BuildRun, upload *BuildUpload, sharedBy *string) (int64, error) {
	var id int64
	err := s.withTx(ctx, func(tx selectionTx) error {
		var found int
		if err := tx.row(ctx, `UPDATE apps SET id=id WHERE id=$1 AND archived_at IS NULL AND organization_id=$2 RETURNING 1`, app.String(), org).Scan(&found); err != nil {
			return err
		}
		if run.ReleaseID != nil {
			err := tx.row(ctx, "SELECT 1 FROM releases WHERE id=$1 AND app_id=$2", *run.ReleaseID, app.String()).Scan(&found)
			if NoRow(err) {
				return ErrRunRelease
			}
			if err != nil {
				return err
			}
		}
		if run.PatchID != nil {
			var release int
			var platform string
			err := tx.row(ctx, `SELECT p.release_id,p.platform FROM patches p JOIN releases r ON r.id=p.release_id WHERE p.id=$1 AND r.app_id=$2`, *run.PatchID, app.String()).Scan(&release, &platform)
			if NoRow(err) {
				return ErrRunPatch
			}
			if err != nil {
				return err
			}
			if run.ReleaseID != nil && *run.ReleaseID != release || platform != "" && platform != run.Platform {
				return ErrRunPlatform
			}
		}
		var uploadID *int64
		if upload != nil {
			if err := purgeExpiredChunks(ctx, tx); err != nil {
				return err
			}
			if err := insertBuildUpload(ctx, tx, upload); err != nil {
				return err
			}
			uploadID = &upload.ID
		}
		raw, err := json.Marshal(run)
		if err != nil {
			return err
		}
		return tx.row(ctx, `INSERT INTO build_runs(app_id,actor,run_id,command,platform,outcome,dry_run,release_id,patch_id,record,upload_id,shared_by,created_at)
 VALUES($1,NULLIF($2,0),$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
			app.String(), actor, run.RunID, run.Command, run.Platform, run.Outcome, *run.DryRun, run.ReleaseID, run.PatchID, string(raw), uploadID, sharedBy, time.Now().Unix()).Scan(&id)
	})
	return id, err
}

func (s *BuildAssets) LinkRun(ctx context.Context, app uuid.UUID, org int, id int64, release int) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		var found int
		if err := tx.row(ctx, `UPDATE apps SET id=id WHERE id=$1 AND archived_at IS NULL AND organization_id=$2 RETURNING 1`, app.String(), org).Scan(&found); err != nil {
			return err
		}
		var platform string
		var eligible bool
		var linked *int
		err := tx.row(ctx, `UPDATE build_runs SET id=id WHERE id=$1 AND app_id=$2
 RETURNING platform, command='release' AND outcome='succeeded' AND NOT dry_run,release_id`, id, app.String()).Scan(&platform, &eligible, &linked)
		if NoRow(err) {
			return ErrRunMissing
		}
		if err != nil {
			return err
		}
		if !eligible {
			return ErrRunIneligible
		}
		if linked != nil {
			if *linked == release {
				return nil
			}
			return ErrRunLinked
		}
		var matches bool
		err = tx.row(ctx, `SELECT EXISTS(SELECT 1 FROM (`+releasePlatformsSQL+`) AS platforms WHERE platform=$2)
 FROM releases WHERE id=$1 AND app_id=$3`, release, platform, app.String()).Scan(&matches)
		if NoRow(err) {
			return ErrRunRelease
		}
		if err != nil {
			return err
		}
		if !matches {
			return ErrRunPlatform
		}
		return tx.exec(ctx, "UPDATE build_runs SET release_id=$1 WHERE id=$2", release, id)
	})
}

func (s *BuildAssets) History(ctx context.Context, app uuid.UUID, org int, before int64) ([]RunRecord, error) {
	result := []RunRecord{}
	err := s.withTx(ctx, func(tx selectionTx) error {
		rows, err := tx.rows(ctx, `SELECT b.id,b.record,b.release_id,b.patch_id,u.storage_key IS NOT NULL,b.shared_by
 FROM build_runs b JOIN apps a ON a.id=b.app_id LEFT JOIN build_uploads u ON u.id=b.upload_id WHERE b.app_id=$1 AND a.organization_id=$2 AND b.id<$3 ORDER BY b.id DESC LIMIT 100`, app.String(), org, before)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var record RunRecord
			var raw string
			var release, patch *int
			if err := rows.Scan(&record.ID, &raw, &release, &patch, &record.Uploaded, &record.SharedBy); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(raw), &record.BuildRun); err != nil {
				return err
			}
			record.ReleaseID, record.PatchID = release, patch
			result = append(result, record)
		}
		return rows.Err()
	})
	return result, err
}
