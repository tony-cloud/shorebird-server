package db

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// transactionStore keeps domain queries on one connection. A callback must use
// the supplied transaction, since SQLite has only one connection per store.
type transactionStore interface {
	withTx(context.Context, func(selectionTx) error) error
}

func (s *SqliteStore) withTx(ctx context.Context, fn func(selectionTx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(sqliteSelectionTx{tx}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PgStore) withTx(ctx context.Context, fn func(selectionTx) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return fn(pgSelectionTx{tx})
	})
}
