package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"modernc.org/sqlite"
)

type AuthorityStore interface {
	AuthorityTransaction(context.Context, int, func(*AuthorityTx) error) error
	GroupedAuthorityTransaction(context.Context, int, func(*AuthorityTx) error) error
}

// AuthorityTx holds the release lock. All reads used to decide eligibility use this transaction.
type AuthorityTx struct {
	ctx          context.Context
	tx           selectionTx
	Release      ReleaseRow
	groupsLocked bool
}

func (t *AuthorityTx) AttachPatchGroups(names []string) error {
	if !t.groupsLocked {
		return errors.New("patch group membership requires an app lock")
	}
	return attachReleaseGroups(t.ctx, t.tx, t.Release.AppID, t.Release.ID, names)
}

func (t *AuthorityTx) Row(q string, args ...any) scanRow { return t.tx.row(t.ctx, q, args...) }
func (t *AuthorityTx) Exec(q string, args ...any) error  { return t.tx.exec(t.ctx, q, args...) }
func (t *AuthorityTx) Rows(q string, args ...any) (selectionRows, error) {
	return t.tx.rows(t.ctx, q, args...)
}
func NoRow(err error) bool { return errors.Is(err, sql.ErrNoRows) || errors.Is(err, pgx.ErrNoRows) }
func runAuthority(ctx context.Context, id int, tx selectionTx, grouped bool, f func(*AuthorityTx) error) error {
	// Membership limits span releases. Lock the app first, in the same
	// order as other group writes, without serializing device checks.
	if grouped {
		if err := lockApp(ctx, tx, releaseAppID, id, false); err != nil {
			return err
		}
	} else if err := lockServiceReleaseApp(ctx, tx, id); err != nil {
		return err
	}
	var release ReleaseRow
	if e := tx.row(ctx, `UPDATE releases SET id=id WHERE id=$1 RETURNING id,app_id,version,selection_protocol`, id).Scan(&release.ID, &release.AppID, &release.Version, &release.SelectionProtocol); e != nil {
		return e
	}
	if release.SelectionProtocol != 3 {
		return ErrSelectionProtocol
	}
	return f(&AuthorityTx{ctx: ctx, tx: tx, Release: release, groupsLocked: grouped})
}
func retryAuthority(ctx context.Context, attempt func() error) error {
	for i := 0; ; i++ {
		err := attempt()
		var pe *pgconn.PgError
		var se *sqlite.Error
		if err == nil || i >= 3 || !(errors.As(err, &pe) && (pe.Code == "40001" || pe.Code == "40P01") || errors.As(err, &se) && (se.Code()&255 == 5 || se.Code()&255 == 6)) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(5<<i) * time.Millisecond):
		}
	}
}
func authorityTransaction(ctx context.Context, store transactionStore, id int, grouped bool, f func(*AuthorityTx) error) error {
	return retryAuthority(ctx, func() error {
		return store.withTx(ctx, func(tx selectionTx) error {
			return runAuthority(ctx, id, tx, grouped, f)
		})
	})
}
func (s *SqliteStore) AuthorityTransaction(ctx context.Context, id int, f func(*AuthorityTx) error) error {
	return authorityTransaction(ctx, s, id, false, f)
}
func (s *PgStore) AuthorityTransaction(ctx context.Context, id int, f func(*AuthorityTx) error) error {
	return authorityTransaction(ctx, s, id, false, f)
}
func (s *SqliteStore) GroupedAuthorityTransaction(ctx context.Context, id int, f func(*AuthorityTx) error) error {
	return authorityTransaction(ctx, s, id, true, f)
}
func (s *PgStore) GroupedAuthorityTransaction(ctx context.Context, id int, f func(*AuthorityTx) error) error {
	return authorityTransaction(ctx, s, id, true, f)
}

// Existing patch readers see rollback state from the release's authority.
const rolledBackNumbers = `SELECT rb.patch_number FROM rolled_back_patches rb JOIN releases r ON r.id=rb.release_id
 WHERE r.id=$1 AND r.selection_protocol<>3
 UNION SELECT p.number FROM patches p JOIN releases r ON r.id=p.release_id
 WHERE p.release_id=$1 AND r.selection_protocol=1 AND p.rolled_back
 AND NOT EXISTS(SELECT 1 FROM patches q WHERE q.release_id=p.release_id AND q.number=p.number AND NOT q.rolled_back)
 UNION SELECT p.number FROM v3_patch_status s JOIN patches p ON p.id=s.patch_id
 WHERE s.release_id=$1 AND s.status='rolledback'`
