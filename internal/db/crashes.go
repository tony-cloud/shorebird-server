package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (s *SqliteStore) migrateCrashReporting(ctx context.Context) error {
	b, err := postgresMigrationFiles.ReadFile("migrations/013_crash_reporting.sql")
	if err != nil {
		return err
	}
	ddl, err := gooseUp(string(b))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, strings.ReplaceAll(ddl, "BIGSERIAL PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT"))
	return err
}

type CrashReportingStore interface {
	SetCrashReporting(context.Context, uuid.UUID, int, bool) error
	RecordCrash(context.Context, *AppRow, CrashRecord) (CrashReceipt, error)
	CrashSummary(context.Context, *AppRow, CrashFilter) (CrashSummary, error)
	CrashGroups(context.Context, *AppRow, CrashFilter) ([]CrashGroup, error)
	CrashDetail(context.Context, *AppRow, int64, int) (CrashDetail, error)
}

type CrashFrame struct {
	ImageKind string `json:"image_kind"`
	PCOffset  uint32 `json:"pc_offset"`
	Symbol    string `json:"symbol,omitempty"`
}

type CrashRecord struct {
	ReleaseID        int          `json:"release_id"`
	Platform         string       `json:"platform"`
	PatchNumber      int          `json:"patch_number"`
	Arch             string       `json:"arch"`
	ExceptionClassID *int32       `json:"exception_class_id"`
	Signal           *int32       `json:"signal"`
	RawFrames        []CrashFrame `json:"raw_frames"`
	ResolvedFrames   []CrashFrame `json:"symbolicated_frames"`
	OccurredAt       time.Time    `json:"occurred_at"`
	Signature        string       `json:"-"`
	Title            string       `json:"-"`
}

type CrashReceipt struct {
	ID      int64 `json:"id"`
	GroupID int64 `json:"group_id"`
}

type CrashFilter struct {
	ReleaseID   int
	Platform    string
	PatchNumber int
	SinceUS     int64
	BeforeID    int64
	Limit       int
}

type CrashSummary struct {
	TotalEvents        int64 `json:"total_events"`
	GroupCount         int64 `json:"group_count"`
	SymbolicatedEvents int64 `json:"symbolicated_events"`
	// The updater has no launch counter. Patch installs are not launches.
	LaunchCount          int64      `json:"launch_count"`
	CrashRateBasisPoints *int64     `json:"crash_rate_basis_points"`
	LastCrashAt          *time.Time `json:"last_crash_at"`
}

type CrashGroup struct {
	ID               int64        `json:"id"`
	ReleaseID        int          `json:"release_id"`
	ReleaseVersion   string       `json:"release_version"`
	Platform         string       `json:"platform"`
	PatchNumber      int          `json:"patch_number"`
	Signature        string       `json:"signature"`
	Title            string       `json:"title"`
	ExceptionClassID *int32       `json:"exception_class_id"`
	Frames           []CrashFrame `json:"frames"`
	EventCount       int64        `json:"event_count"`
	FirstSeenAt      time.Time    `json:"first_seen_at"`
	LastSeenAt       time.Time    `json:"last_seen_at"`
}

type CrashEvent struct {
	CrashRecord
	ID             int64     `json:"id"`
	IsSymbolicated bool      `json:"is_symbolicated"`
	CreatedAt      time.Time `json:"created_at"`
}

type CrashDetail struct {
	Group        CrashGroup   `json:"group"`
	RecentEvents []CrashEvent `json:"recent_events"`
}

func (s *SqliteStore) SetCrashReporting(ctx context.Context, appID uuid.UUID, org int, enabled bool) error {
	return setCrashReporting(ctx, s, appID, org, enabled, "strftime('%Y-%m-%dT%H:%M:%fZ','now')")
}
func (s *PgStore) SetCrashReporting(ctx context.Context, appID uuid.UUID, org int, enabled bool) error {
	return setCrashReporting(ctx, s, appID, org, enabled, "NOW()")
}
func setCrashReporting(ctx context.Context, s transactionStore, appID uuid.UUID, org int, enabled bool, now string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		var found int
		return tx.row(ctx, `UPDATE apps SET crash_reporting_enabled=$1, updated_at=`+now+`
			WHERE id=$2 AND organization_id=$3 AND (archived_at IS NULL OR NOT $1) RETURNING 1`,
			enabled, appID.String(), org).Scan(&found)
	})
}

func (s *SqliteStore) RecordCrash(ctx context.Context, app *AppRow, c CrashRecord) (CrashReceipt, error) {
	return recordCrash(ctx, s, app, c)
}
func (s *PgStore) RecordCrash(ctx context.Context, app *AppRow, c CrashRecord) (CrashReceipt, error) {
	return recordCrash(ctx, s, app, c)
}

func matchCrashBuild(ctx context.Context, tx selectionTx, appID uuid.UUID, c CrashRecord) error {
	var found int
	if c.PatchNumber > 0 {
		return tx.row(ctx, `SELECT 1 FROM releases r JOIN patches p ON p.release_id=r.id
			JOIN patch_artifacts a ON a.patch_id=p.id WHERE r.app_id=$1 AND r.id=$2
			AND p.number=$3 AND (p.platform='' OR p.platform=$4) AND a.platform=$4 AND a.arch=$5`,
			appID.String(), c.ReleaseID, c.PatchNumber, c.Platform, c.Arch).Scan(&found)
	}
	// The CLI uses the package name as the artifact arch for Apple and
	// desktop releases. Protocol 3 records each CPU in its signed targets.
	return tx.row(ctx, `SELECT 1 FROM releases r WHERE r.app_id=$1 AND r.id=$2 AND (
		EXISTS (SELECT 1 FROM v3_targets t WHERE t.release_id=r.id AND t.platform=$3 AND t.arch=$4)
		OR EXISTS (SELECT 1 FROM release_artifacts a WHERE a.release_id=r.id AND a.platform=$3 AND
			(a.arch=$4 OR (r.selection_protocol<>3 AND (
				(a.platform='ios' AND a.arch IN ('xcarchive','runner','xcframework') AND $4 IN ('aarch64','arm64'))
				OR (a.platform='macos' AND a.arch='app' AND $4 IN ('aarch64','arm64','x86_64'))
				OR (a.platform='linux' AND a.arch='bundle' AND $4 IN ('aarch64','arm64','x86_64'))
				OR (a.platform='linux' AND a.arch IN ('bundle_arm64','bundle_aarch64') AND $4 IN ('aarch64','arm64'))
				OR (a.platform='windows' AND a.arch='win_archive' AND $4='x86_64')
				OR (a.platform='windows' AND a.arch IN ('win_archive_arm64','win_archive_aarch64') AND $4 IN ('aarch64','arm64'))
			)))))`, appID.String(), c.ReleaseID, c.Platform, c.Arch).Scan(&found)
}

func recordCrash(ctx context.Context, s transactionStore, app *AppRow, c CrashRecord) (CrashReceipt, error) {
	var receipt CrashReceipt
	raw, err := json.Marshal(c.RawFrames)
	if err != nil {
		return receipt, err
	}
	var resolved *string
	if len(c.ResolvedFrames) > 0 {
		b, err := json.Marshal(c.ResolvedFrames)
		if err != nil {
			return receipt, err
		}
		str := string(b)
		resolved = &str
	}
	err = s.withTx(ctx, func(tx selectionTx) error {
		// Serialize imports with transfers, archive and opt-out. Recheck ownership
		// after object storage access and before committing any crash data.
		var found int
		if err := tx.row(ctx, `UPDATE apps SET crash_reporting_enabled=TRUE
			WHERE id=$1 AND organization_id=$2 AND crash_reporting_enabled AND archived_at IS NULL
			RETURNING 1`, app.ID.String(), app.OrganizationID).Scan(&found); err != nil {
			return err
		}
		if err := matchCrashBuild(ctx, tx, app.ID, c); err != nil {
			return err
		}
		// A signature covers the complete raw stack, arch, exception and signal.
		// Share these immutable fields, but retain each event's actual resolution.
		if err := tx.row(ctx, `INSERT INTO crash_groups
			(release_id, platform, patch_number, arch, exception_class_id, signal, signature,
			 raw_frames, resolved_frames, title, event_count, first_seen_us, last_seen_us)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,1,$11,$11)
			ON CONFLICT(release_id,platform,patch_number,signature) DO UPDATE SET
			 event_count=crash_groups.event_count+1,
			 resolved_frames=COALESCE(excluded.resolved_frames,crash_groups.resolved_frames),
			 title=CASE WHEN excluded.resolved_frames IS NULL THEN crash_groups.title ELSE excluded.title END,
			 first_seen_us=CASE WHEN excluded.first_seen_us<crash_groups.first_seen_us THEN excluded.first_seen_us ELSE crash_groups.first_seen_us END,
			 last_seen_us=CASE WHEN excluded.last_seen_us>crash_groups.last_seen_us THEN excluded.last_seen_us ELSE crash_groups.last_seen_us END
			RETURNING id`, c.ReleaseID, c.Platform, c.PatchNumber, c.Arch, c.ExceptionClassID, c.Signal, c.Signature,
			string(raw), resolved, c.Title, c.OccurredAt.UnixMicro()).Scan(&receipt.GroupID); err != nil {
			return err
		}
		return tx.row(ctx, `INSERT INTO crash_events(group_id,resolved_frames,occurred_us,created_us)
			VALUES ($1,$2,$3,$4) RETURNING id`, receipt.GroupID, resolved, c.OccurredAt.UnixMicro(), time.Now().UnixMicro()).Scan(&receipt.ID)
	})
	return receipt, err
}

const crashFrom = ` FROM crash_groups g JOIN releases r ON r.id=g.release_id JOIN apps a ON a.id=r.app_id `
const crashScope = ` WHERE a.id=$1 AND a.organization_id=$2 AND a.crash_reporting_enabled `
const crashFilter = ` AND ($3=0 OR g.release_id=$3) AND ($4='' OR g.platform=$4) `

func (s *SqliteStore) CrashSummary(ctx context.Context, app *AppRow, f CrashFilter) (CrashSummary, error) {
	return crashSummary(ctx, s, app, f)
}
func (s *PgStore) CrashSummary(ctx context.Context, app *AppRow, f CrashFilter) (CrashSummary, error) {
	return crashSummary(ctx, s, app, f)
}
func crashSummary(ctx context.Context, s transactionStore, app *AppRow, f CrashFilter) (CrashSummary, error) {
	var result CrashSummary
	err := s.withTx(ctx, func(tx selectionTx) error {
		var last sql.NullInt64
		if err := tx.row(ctx, `SELECT COUNT(*),COUNT(DISTINCT g.id),COUNT(e.resolved_frames),MAX(e.occurred_us)`+
			crashFrom+` JOIN crash_events e ON e.group_id=g.id `+crashScope+crashFilter+` AND e.occurred_us >= $5`,
			app.ID.String(), app.OrganizationID, f.ReleaseID, f.Platform, f.SinceUS).Scan(
			&result.TotalEvents, &result.GroupCount, &result.SymbolicatedEvents, &last); err != nil {
			return err
		}
		if last.Valid {
			at := time.UnixMicro(last.Int64).UTC()
			result.LastCrashAt = &at
		}
		return nil
	})
	return result, err
}

const crashSelect = `SELECT g.id,g.release_id,r.version,g.platform,g.patch_number,g.signature,g.title,
	g.exception_class_id,g.raw_frames,g.resolved_frames,g.event_count,g.first_seen_us,g.last_seen_us,g.arch,g.signal` + crashFrom + crashScope

func scanCrashGroup(row scanRow, g *CrashGroup, record *CrashRecord) error {
	var first, last int64
	var raw string
	var resolved sql.NullString
	if err := row.Scan(&g.ID, &g.ReleaseID, &g.ReleaseVersion, &g.Platform, &g.PatchNumber, &g.Signature, &g.Title,
		&g.ExceptionClassID, &raw, &resolved, &g.EventCount, &first, &last, &record.Arch, &record.Signal); err != nil {
		return err
	}
	g.FirstSeenAt = time.UnixMicro(first).UTC()
	g.LastSeenAt = time.UnixMicro(last).UTC()
	record.ReleaseID, record.Platform, record.PatchNumber, record.ExceptionClassID = g.ReleaseID, g.Platform, g.PatchNumber, g.ExceptionClassID
	if err := json.Unmarshal([]byte(raw), &record.RawFrames); err != nil {
		return err
	}
	g.Frames = record.RawFrames
	if resolved.Valid {
		g.Frames = nil
		return json.Unmarshal([]byte(resolved.String), &g.Frames)
	}
	return nil
}

func (s *SqliteStore) CrashGroups(ctx context.Context, app *AppRow, f CrashFilter) ([]CrashGroup, error) {
	return crashGroups(ctx, s, app, f)
}
func (s *PgStore) CrashGroups(ctx context.Context, app *AppRow, f CrashFilter) ([]CrashGroup, error) {
	return crashGroups(ctx, s, app, f)
}
func crashGroups(ctx context.Context, s transactionStore, app *AppRow, f CrashFilter) ([]CrashGroup, error) {
	groups := []CrashGroup{}
	err := s.withTx(ctx, func(tx selectionTx) error {
		rows, err := tx.rows(ctx, crashSelect+crashFilter+` AND ($5<0 OR g.patch_number=$5)
			AND g.id<$6 ORDER BY g.id DESC LIMIT $7`, app.ID.String(), app.OrganizationID, f.ReleaseID, f.Platform, f.PatchNumber, f.BeforeID, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g CrashGroup
			if err := scanCrashGroup(rows, &g, &CrashRecord{}); err != nil {
				return err
			}
			groups = append(groups, g)
		}
		return rows.Err()
	})
	return groups, err
}

func (s *SqliteStore) CrashDetail(ctx context.Context, app *AppRow, id int64, limit int) (CrashDetail, error) {
	return crashDetail(ctx, s, app, id, limit)
}
func (s *PgStore) CrashDetail(ctx context.Context, app *AppRow, id int64, limit int) (CrashDetail, error) {
	return crashDetail(ctx, s, app, id, limit)
}
func crashDetail(ctx context.Context, s transactionStore, app *AppRow, id int64, limit int) (CrashDetail, error) {
	detail := CrashDetail{RecentEvents: []CrashEvent{}}
	err := s.withTx(ctx, func(tx selectionTx) error {
		var record CrashRecord
		if err := scanCrashGroup(tx.row(ctx, crashSelect+` AND g.id=$3`, app.ID.String(), app.OrganizationID, id), &detail.Group, &record); err != nil {
			return err
		}
		rows, err := tx.rows(ctx, `SELECT id, resolved_frames, occurred_us, created_us FROM crash_events
			WHERE group_id=$1 ORDER BY occurred_us DESC,id DESC LIMIT $2`, id, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e := CrashEvent{CrashRecord: record}
			var occurred, created int64
			var resolved sql.NullString
			if err := rows.Scan(&e.ID, &resolved, &occurred, &created); err != nil {
				return err
			}
			e.OccurredAt = time.UnixMicro(occurred).UTC()
			e.CreatedAt = time.UnixMicro(created).UTC()
			e.IsSymbolicated = resolved.Valid
			if resolved.Valid {
				if err := json.Unmarshal([]byte(resolved.String), &e.ResolvedFrames); err != nil {
					return fmt.Errorf("decode crash frames: %w", err)
				}
			}
			detail.RecentEvents = append(detail.RecentEvents, e)
		}
		return rows.Err()
	})
	return detail, err
}
