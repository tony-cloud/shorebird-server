package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
)

type BuildAssetsStore interface {
	BuildAssets() *BuildAssets
	GetSymbolKey(context.Context, uuid.UUID, string, int, string, string) (string, error)
	GetPatchAssetManifest(context.Context, uuid.UUID, int) (*PatchAssetManifest, error)
}

type BuildAssets struct{ transactionStore }

func (s *SqliteStore) BuildAssets() *BuildAssets { return &BuildAssets{s} }
func (s *PgStore) BuildAssets() *BuildAssets     { return &BuildAssets{s} }

func (s *SqliteStore) migrateBuildAssets(ctx context.Context) error {
	// The three schemas use portable SQL apart from the serial key and column types.
	types := strings.NewReplacer("BIGSERIAL PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT", "UUID", "TEXT", "BYTEA", "BLOB")
	for _, name := range []string{"010_build_uploads", "011_build_runs", "012_patch_assets"} {
		data, err := postgresMigrationFiles.ReadFile("migrations/" + name + ".sql")
		if err != nil {
			return err
		}
		up, err := gooseUp(string(data))
		if err != nil {
			return err
		}
		if _, err = s.db.ExecContext(ctx, types.Replace(up)); err != nil {
			return err
		}
	}
	return nil
}

var (
	ErrBuildRange    = errors.New("invalid upload range")
	ErrBuildDigest   = errors.New("upload digest mismatch")
	ErrBuildClosed   = errors.New("upload unavailable")
	ErrBuildPlatform = errors.New("platform mismatch")
	ErrBuildFrozen   = errors.New("patch is already published")
)

type BuildUpload struct {
	OrganizationID                    int
	ID                                int64
	TokenHash                         string
	AppID                             uuid.UUID
	ReleaseID, PatchID                int
	Kind, Platform, Arch, Compression string
	Size                              int64
	ExpectedHash                      string
}

func insertBuildUpload(ctx context.Context, t selectionTx, u *BuildUpload) error {
	return t.row(ctx, `INSERT INTO build_uploads(token_hash,app_id,release_id,patch_id,kind,platform,arch,compression,size_bytes,expected_hash,expires_at,organization_id)
 SELECT $1,$2,NULLIF($3,0),NULLIF($4,0),$5,$6,$7,$8,$9,$10,$11,organization_id
 FROM apps WHERE id=$2 AND archived_at IS NULL AND organization_id=$12
 AND ($5 NOT IN ('release','patch') OR crash_reporting_enabled) RETURNING id`,
		u.TokenHash, u.AppID.String(), u.ReleaseID, u.PatchID, u.Kind, u.Platform, u.Arch, u.Compression, u.Size, u.ExpectedHash, time.Now().Add(24*time.Hour).Unix(), u.OrganizationID).Scan(&u.ID)
}

func purgeExpiredChunks(ctx context.Context, tx selectionTx) error {
	return tx.exec(ctx, `DELETE FROM build_upload_chunks WHERE upload_id IN (SELECT id FROM build_uploads WHERE expires_at<=$1 AND storage_key IS NULL)`, time.Now().Unix())
}

func (s *BuildAssets) OpenUploads(ctx context.Context, uploads []BuildUpload) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		if len(uploads) == 0 {
			return ErrBuildRange
		}
		first := uploads[0]
		protocol, err := lockPatchRelease(ctx, tx, first.AppID, first.ReleaseID)
		if err != nil {
			return err
		}
		if first.Kind == "asset" {
			if protocol != 1 {
				return ErrSelectionProtocol
			}
			if err = assetWritable(ctx, tx, first.PatchID, first.ReleaseID, first.Platform); err != nil {
				return err
			}
		}
		// Discard abandoned chunks while keeping the publication guard for unfinished patches.
		if err = purgeExpiredChunks(ctx, tx); err != nil {
			return err
		}
		for i := range uploads {
			u := &uploads[i]
			if u.AppID != first.AppID || u.ReleaseID != first.ReleaseID || u.PatchID != first.PatchID || u.Kind != first.Kind || u.Platform != first.Platform {
				return ErrBuildClosed
			}
			if err := insertBuildUpload(ctx, tx, u); err != nil {
				return err
			}
		}
		return nil
	})
}

type BuildChunk struct {
	TokenHash    string
	Start, Total int64
	Query        bool
	Body         []byte
}
type BuildProgress struct {
	ReplacedKey string
	Received    int64
	Complete    bool
}
type SaveBuildObject func(BuildUpload, io.Reader) (key, digest string, err error)

// The database serializes overlapping PUTs, including requests to different
// replicas. The final object is private until its key and digest commit.
func (s *BuildAssets) Append(ctx context.Context, c BuildChunk, save SaveBuildObject) (BuildProgress, error) {
	var p BuildProgress
	err := s.withTx(ctx, func(tx selectionTx) error {
		var u BuildUpload
		// Serialize finalization with app transfer, archive and crash reporting opt-out.
		var active int
		err := tx.row(ctx, `UPDATE apps SET id=id WHERE id=(SELECT app_id FROM build_uploads WHERE token_hash=$1 AND expires_at>$2)
 AND archived_at IS NULL RETURNING 1`, c.TokenHash, time.Now().Unix()).Scan(&active)
		if NoRow(err) {
			return ErrBuildClosed
		}
		if err != nil {
			return err
		}
		err = tx.row(ctx, `UPDATE build_uploads SET received=received WHERE token_hash=$1 AND expires_at>$2
 AND EXISTS (SELECT 1 FROM apps a WHERE a.id=build_uploads.app_id AND a.organization_id=build_uploads.organization_id AND a.archived_at IS NULL
 AND (build_uploads.kind NOT IN ('release','patch') OR a.crash_reporting_enabled))
 RETURNING id,app_id,COALESCE(release_id,0),COALESCE(patch_id,0),kind,platform,arch,compression,size_bytes,expected_hash,received,storage_key IS NOT NULL`,
			c.TokenHash, time.Now().Unix()).Scan(&u.ID, &u.AppID, &u.ReleaseID, &u.PatchID, &u.Kind, &u.Platform, &u.Arch, &u.Compression, &u.Size, &u.ExpectedHash, &p.Received, &p.Complete)
		if NoRow(err) {
			return ErrBuildClosed
		}
		if err != nil {
			return err
		}
		if c.Total != u.Size {
			return ErrBuildRange
		}
		if c.Query && (u.Size > 0 || p.Complete) {
			return nil
		}
		if p.Complete {
			return ErrBuildClosed
		}
		if c.Start != p.Received || int64(len(c.Body)) > u.Size-p.Received {
			return ErrBuildRange
		}
		if len(c.Body) > 0 {
			if err = tx.exec(ctx, "INSERT INTO build_upload_chunks(upload_id,byte_offset,body) VALUES($1,$2,$3)", u.ID, c.Start, c.Body); err != nil {
				return err
			}
			p.Received += int64(len(c.Body))
		}
		if p.Received < u.Size {
			return tx.exec(ctx, "UPDATE build_uploads SET received=$1 WHERE id=$2", p.Received, u.ID)
		}
		const orderedChunks = "SELECT body FROM build_upload_chunks WHERE upload_id=$1 ORDER BY byte_offset"
		// Validate before invoking storage. A bad final chunk can be retried without
		// leaving an unreferenced object on every attempt.
		if u.ExpectedHash != "" {
			rows, err := tx.rows(ctx, orderedChunks, u.ID)
			if err != nil {
				return err
			}
			hash := sha256.New()
			n, err := io.Copy(hash, &chunkReader{rows: rows})
			rows.Close()
			if err != nil {
				return err
			}
			if n != u.Size || hex.EncodeToString(hash.Sum(nil)) != u.ExpectedHash {
				return ErrBuildDigest
			}
		}
		if u.Kind == "asset" {
			// A repeat upload can repair a missing staging object. Committed
			// digests remain pinned to their original immutable objects.
			var committed bool
			err = tx.row(ctx, "SELECT storage_key,committed FROM patch_asset_blobs WHERE patch_id=$1 AND digest=$2", u.PatchID, u.ExpectedHash).Scan(&p.ReplacedKey, &committed)
			if err != nil && !NoRow(err) {
				return err
			}
			if committed {
				// The checked bytes match an immutable blob. Acknowledge a
				// publishing retry without changing the stored object.
				existing := p.ReplacedKey
				p.ReplacedKey = ""
				if err = tx.exec(ctx, "UPDATE build_uploads SET received=size_bytes,storage_key=$1,digest=expected_hash WHERE id=$2", existing, u.ID); err != nil {
					return err
				}
				p.Complete = true
				return tx.exec(ctx, "DELETE FROM build_upload_chunks WHERE upload_id=$1", u.ID)
			}
		}
		rows, err := tx.rows(ctx, orderedChunks, u.ID)
		if err != nil {
			return err
		}
		stream := &chunkReader{rows: rows}
		key, digest, err := save(u, stream)
		rows.Close()
		if err != nil {
			return err
		}
		if stream.read != u.Size || u.ExpectedHash != "" && digest != u.ExpectedHash {
			return ErrBuildDigest
		}
		if err = tx.exec(ctx, "UPDATE build_uploads SET received=size_bytes,storage_key=$1,digest=$2 WHERE id=$3", key, digest, u.ID); err != nil {
			return err
		}
		if err = tx.exec(ctx, "DELETE FROM build_upload_chunks WHERE upload_id=$1", u.ID); err != nil {
			return err
		}
		p.Complete = true
		switch u.Kind {
		case "asset":
			return tx.exec(ctx, `INSERT INTO patch_asset_blobs(patch_id,digest,size_bytes,storage_key) VALUES($1,$2,$3,$4)
 ON CONFLICT(patch_id,digest) DO UPDATE SET storage_key=excluded.storage_key, size_bytes=excluded.size_bytes WHERE NOT patch_asset_blobs.committed`, u.PatchID, digest, u.Size, key)
		case "patch", "release":
			id := u.ReleaseID
			if u.Kind == "patch" {
				id = u.PatchID
			}
			return tx.exec(ctx, `INSERT INTO build_symbols(app_id,kind,target_id,platform,arch,upload_id,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(app_id,kind,target_id,platform,arch)
 DO UPDATE SET upload_id=excluded.upload_id,expires_at=excluded.expires_at`,
				u.AppID.String(), u.Kind, id, u.Platform, u.Arch, u.ID, time.Now().Add(90*24*time.Hour).Unix())
		}
		return nil
	})
	return p, err
}

// After a failed commit, lock the session before checking whether the server
// actually accepted the object. A failed connection can hide a committed write.
func (s *BuildAssets) Unpublished(ctx context.Context, id int64, key string) (bool, error) {
	var unused bool
	err := s.withTx(ctx, func(tx selectionTx) error {
		err := tx.row(ctx, `UPDATE build_uploads SET received=received WHERE id=$1 RETURNING storage_key IS NULL OR storage_key<>$2`, id, key).Scan(&unused)
		if NoRow(err) {
			unused = true
			return nil
		}
		return err
	})
	return unused, err
}

type chunkReader struct {
	rows  selectionRows
	chunk bytes.Reader
	read  int64
}

func (r *chunkReader) Read(b []byte) (int, error) {
	if r.chunk.Len() == 0 {
		if !r.rows.Next() {
			if err := r.rows.Err(); err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
		var chunk []byte
		if err := r.rows.Scan(&chunk); err != nil {
			return 0, err
		}
		r.chunk.Reset(chunk)
	}
	n, err := r.chunk.Read(b)
	r.read += int64(n)
	return n, err
}

func symbolKey(ctx context.Context, s transactionStore, app uuid.UUID, kind string, id int, platform, arch string) (string, error) {
	var key string
	err := s.withTx(ctx, func(tx selectionTx) error {
		return tx.row(ctx, `SELECT u.storage_key FROM build_symbols b JOIN build_uploads u ON u.id=b.upload_id
 JOIN apps a ON a.id=b.app_id WHERE b.app_id=$1 AND b.kind=$2 AND b.target_id=$3 AND b.platform=$4 AND b.arch=$5
 AND b.expires_at>$6 AND a.crash_reporting_enabled`, app.String(), kind, id, platform, arch, time.Now().Unix()).Scan(&key)
	})
	if NoRow(err) {
		return "", nil
	}
	return key, err
}
func (s *SqliteStore) GetSymbolKey(ctx context.Context, a uuid.UUID, k string, id int, p, arch string) (string, error) {
	return symbolKey(ctx, s, a, k, id, p, arch)
}
func (s *PgStore) GetSymbolKey(ctx context.Context, a uuid.UUID, k string, id int, p, arch string) (string, error) {
	return symbolKey(ctx, s, a, k, id, p, arch)
}
