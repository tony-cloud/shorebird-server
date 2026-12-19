package db

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (s *SqliteStore) DevicePatchCandidates(ctx context.Context, app uuid.UUID, release int, channel, arch, platform, client string) ([]PatchWithArtifactRow, []int, error) {
	return devicePatchCandidates(ctx, s.withTx, app, release, channel, arch, platform, client)
}
func (s *PgStore) DevicePatchCandidates(ctx context.Context, app uuid.UUID, release int, channel, arch, platform, client string) ([]PatchWithArtifactRow, []int, error) {
	return devicePatchCandidates(ctx, s.withPatchSnapshot, app, release, channel, arch, platform, client)
}

// A concurrent rollforward must not put the same number in both the revocation
// list and the signed patch offer. Read both from the same snapshot.
func (s *PgStore) withPatchSnapshot(ctx context.Context, fn func(selectionTx) error) error {
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	return pgx.BeginTxFunc(ctx, s.pool, opts, func(tx pgx.Tx) error { return fn(pgSelectionTx{tx}) })
}

// devicePatchCandidates returns revocations for the requesting platform even when the
// channel is missing. A device outside a staged rollout keeps its previous
// eligible update until it joins the new cohort.
func devicePatchCandidates(ctx context.Context, snapshot func(context.Context, func(selectionTx) error) error, app uuid.UUID, release int, channel, arch, platform, client string) ([]PatchWithArtifactRow, []int, error) {
	revoked := []int{}
	var patches []PatchWithArtifactRow
	err := snapshot(ctx, func(tx selectionTx) error {
		var archived bool
		if err := tx.row(ctx, `SELECT a.archived_at IS NOT NULL FROM apps a JOIN releases r ON a.id=r.app_id
 WHERE a.id=$1 AND r.id=$2 AND r.selection_protocol=1`, app.String(), release).Scan(&archived); err != nil {
			return err
		}
		if archived {
			return ErrAppArchived
		}
		rows, err := tx.rows(ctx, `SELECT patch_number FROM rolled_back_patches WHERE release_id=$1
 UNION SELECT number FROM patches WHERE release_id=$1 AND rolled_back AND (platform='' OR platform=$2) ORDER BY 1`, release, platform)
		if err != nil {
			return err
		}
		for rows.Next() {
			var n int
			if err = rows.Scan(&n); err != nil {
				rows.Close()
				return err
			}
			revoked = append(revoked, n)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		rows, err = tx.rows(ctx, `SELECT p.id,p.number,p.notes,p.created_at,a.hash,a.storage_key,a.hash_signature,a.offline_expires_at,a.size,
 c.id,COALESCE(pc.rollout,'')
 FROM patches p JOIN patch_channels pc ON pc.patch_id=p.id JOIN channels c ON c.id=pc.channel_id
 JOIN patch_artifacts a ON a.patch_id=p.id
 JOIN releases r ON r.id=p.release_id JOIN apps app ON app.id=r.app_id
 WHERE p.release_id=$1 AND c.app_id=$2 AND r.app_id=$2 AND app.archived_at IS NULL AND r.selection_protocol=1
 AND c.name=$3 AND a.arch=$4 AND a.platform=$5
 AND NOT EXISTS(SELECT 1 FROM patch_artifacts n WHERE n.patch_id=a.patch_id AND n.platform=a.platform AND n.arch=a.arch AND n.id>a.id)
 AND NOT p.rolled_back AND NOT EXISTS(SELECT 1 FROM rolled_back_patches rb WHERE rb.release_id=p.release_id AND rb.patch_number=p.number)
 AND (NOT EXISTS(SELECT 1 FROM patch_target_devices d WHERE d.patch_id=p.id) OR
 ($6<>'' AND EXISTS(SELECT 1 FROM patch_target_devices d WHERE d.patch_id=p.id AND d.client_id=$6)))
 ORDER BY p.number DESC,a.id DESC`, release, app.String(), channel, arch, platform, client)
		if err != nil {
			return err
		}
		defer rows.Close()
		now := time.Now().UTC()
		for rows.Next() {
			p := PatchWithArtifactRow{ReleaseID: release}
			var channelID int
			var raw string
			if err = rows.Scan(&p.ID, &p.Number, &p.Notes, &p.CreatedAt, &p.Hash, &p.StorageKey, &p.HashSignature, &p.OfflineExpiresAt, &p.Size, &channelID, &raw); err != nil {
				return err
			}
			rollout, e := activeRollout(raw, now)
			if e != nil {
				return e
			}
			if rolloutEligible(app.String(), release, channelID, client, rollout.Percentage) {
				patches = append(patches, p)
			}
		}
		return rows.Err()
	})
	return patches, revoked, err
}
