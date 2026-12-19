package db

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrAssetMissing  = errors.New("patch_asset_blob_missing")
	ErrAssetSize     = errors.New("patch_asset_blob_size_mismatch")
	ErrAssetConflict = errors.New("patch_asset_commit_already_committed")
)

type PatchAssetManifest struct {
	Hash      string `json:"hash"`
	Signature string `json:"hash_signature,omitempty"`
	Size      int64  `json:"asset_bytes"`
	Platform  string `json:"-"`
	Revision  string `json:"-"`
	Content   string `json:"-"`
}

func assetWritable(ctx context.Context, tx selectionTx, patch, release int, platform string) error {
	var frozen, valid bool
	err := tx.row(ctx, `SELECT p.rolled_back OR EXISTS(SELECT 1 FROM patch_channels WHERE patch_id=p.id),
 (p.platform='' OR p.platform=$1) AND EXISTS(SELECT 1 FROM patch_artifacts WHERE patch_id=p.id AND platform=$1)
 AND NOT EXISTS(SELECT 1 FROM patch_artifacts WHERE patch_id=p.id AND platform<>$1)
 FROM patches p WHERE p.id=$2 AND p.release_id=$3`, platform, patch, release).Scan(&frozen, &valid)
	if err != nil {
		return err
	}
	if frozen {
		return ErrBuildFrozen
	}
	if !valid {
		return ErrBuildPlatform
	}
	return nil
}

func (s *BuildAssets) CommitManifest(ctx context.Context, app uuid.UUID, org, release, patch int, m PatchAssetManifest, blobs map[string]int64, verify func(key, hash string, size int64) error) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		protocol, err := lockPatchRelease(ctx, tx, app, release)
		if err != nil {
			return err
		}
		var found int
		if err = tx.row(ctx, "SELECT 1 FROM apps WHERE id=$1 AND organization_id=$2", app.String(), org).Scan(&found); err != nil {
			return err
		}
		if protocol != 1 {
			return ErrSelectionProtocol
		}
		if err = assetWritable(ctx, tx, patch, release, m.Platform); err != nil {
			return err
		}
		var digest, signature string
		err = tx.row(ctx, `SELECT digest,signature FROM patch_asset_manifests WHERE patch_id=$1`, patch).Scan(&digest, &signature)
		if err == nil {
			if digest != m.Hash || signature != m.Signature {
				return ErrAssetConflict
			}
			return nil
		}
		if !NoRow(err) {
			return err
		}
		for hash, size := range blobs {
			var key string
			var stored int64
			err = tx.row(ctx, `UPDATE patch_asset_blobs SET committed=TRUE WHERE patch_id=$1 AND digest=$2 RETURNING storage_key,size_bytes`, patch, hash).Scan(&key, &stored)
			if NoRow(err) {
				return ErrAssetMissing
			}
			if err != nil {
				return err
			}
			if stored != size {
				return ErrAssetSize
			}
			if err = verify(key, hash, size); err != nil {
				return err
			}
		}
		return tx.exec(ctx, `INSERT INTO patch_asset_manifests(patch_id,platform,manifest,digest,signature,asset_bytes) VALUES($1,$2,$3,$4,$5,$6)`,
			patch, m.Platform, m.Content, m.Hash, m.Signature, m.Size)
	})
}

func getPatchAssetManifest(ctx context.Context, s transactionStore, app uuid.UUID, patch int) (*PatchAssetManifest, error) {
	var m PatchAssetManifest
	err := s.withTx(ctx, func(tx selectionTx) error {
		return tx.row(ctx, `SELECT m.platform,m.digest,m.signature,m.asset_bytes,r.flutter_revision
 FROM patch_asset_manifests m JOIN patches p ON p.id=m.patch_id JOIN releases r ON r.id=p.release_id
 WHERE p.id=$1 AND r.app_id=$2 AND r.selection_protocol=1`, patch, app.String()).Scan(&m.Platform, &m.Hash, &m.Signature, &m.Size, &m.Revision)
	})
	if NoRow(err) {
		return nil, nil
	}
	return &m, err
}
func (s *SqliteStore) GetPatchAssetManifest(ctx context.Context, a uuid.UUID, id int) (*PatchAssetManifest, error) {
	return getPatchAssetManifest(ctx, s, a, id)
}
func (s *PgStore) GetPatchAssetManifest(ctx context.Context, a uuid.UUID, id int) (*PatchAssetManifest, error) {
	return getPatchAssetManifest(ctx, s, a, id)
}

func (s *BuildAssets) GrantAssets(ctx context.Context, patch int, tokenHash string, expires int64) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		if err := tx.exec(ctx, `DELETE FROM patch_asset_grants WHERE expires_at<=$1`, time.Now().Unix()); err != nil {
			return err
		}
		return tx.exec(ctx, `INSERT INTO patch_asset_grants(token_hash,patch_id,expires_at,organization_id)
 SELECT $1,p.id,$2,a.organization_id FROM patches p JOIN releases r ON r.id=p.release_id JOIN apps a ON a.id=r.app_id WHERE p.id=$3`, tokenHash, expires, patch)
	})
}

type AssetFile struct {
	Content, Key, Hash, Revision string
	Size                         int64
}

func (s *BuildAssets) AssetFile(ctx context.Context, tokenHash, file string) (AssetFile, error) {
	var f AssetFile
	err := s.withTx(ctx, func(tx selectionTx) error {
		const from = ` FROM patch_asset_grants g JOIN patch_asset_manifests m ON m.patch_id=g.patch_id
 JOIN patches p ON p.id=m.patch_id JOIN releases r ON r.id=p.release_id JOIN apps a ON a.id=r.app_id
 WHERE g.token_hash=$1 AND g.expires_at>$2 AND a.organization_id=g.organization_id AND a.archived_at IS NULL AND r.selection_protocol=1 AND NOT p.rolled_back
 AND EXISTS(SELECT 1 FROM patch_channels WHERE patch_id=p.id)
 AND NOT EXISTS(SELECT 1 FROM rolled_back_patches rb WHERE rb.release_id=p.release_id AND rb.patch_number=p.number)`
		now := time.Now().Unix()
		if file == "manifest.json" {
			return tx.row(ctx, `SELECT m.manifest,m.digest,r.flutter_revision`+from, tokenHash, now).Scan(&f.Content, &f.Hash, &f.Revision)
		}
		return tx.row(ctx, `SELECT b.storage_key,b.digest,b.size_bytes,allowed.flutter_revision FROM patch_asset_blobs b JOIN
 (SELECT g.patch_id,r.flutter_revision`+from+`) AS allowed ON b.patch_id=allowed.patch_id WHERE b.committed AND b.digest=$3`, tokenHash, now, file).Scan(&f.Key, &f.Hash, &f.Size, &f.Revision)
	})
	return f, err
}
