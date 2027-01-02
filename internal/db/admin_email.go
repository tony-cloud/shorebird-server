package db

import (
	"context"
	"time"
)

// Lock both rows so an admin demotion, password change or sign-out that
// committed after middleware authentication cannot authorize this write.
func adminSessionHashTx(ctx context.Context, tx selectionTx, actorID int, sessionID string) (string, error) {
	var hash string
	err := tx.row(ctx, `UPDATE users SET name=name WHERE id=$1 AND is_admin AND email_verified AND NOT must_change_password
		RETURNING password_hash`, actorID).Scan(&hash)
	if err == nil {
		err = tx.row(ctx, `UPDATE auth_sessions SET last_used_ms=last_used_ms
			WHERE user_id=$1 AND id=$2 AND origin='console' AND expires_ms>$3 RETURNING user_id`,
			actorID, sessionID, time.Now().UnixMilli()).Scan(&actorID)
	}
	if NoRow(err) {
		return "", ErrNotAdmin
	}
	return hash, err
}

func (s *SqliteStore) MarkUserEmailVerifiedBy(ctx context.Context, actorID int, sessionID string, userID int, email string) error {
	return markUserEmailVerifiedBy(ctx, s, actorID, sessionID, userID, email)
}

func (s *PgStore) MarkUserEmailVerifiedBy(ctx context.Context, actorID int, sessionID string, userID int, email string) error {
	return markUserEmailVerifiedBy(ctx, s, actorID, sessionID, userID, email)
}

func markUserEmailVerifiedBy(ctx context.Context, s transactionStore, actorID int, sessionID string, userID int, email string) error {
	return withAccountWrite(ctx, s, func(tx selectionTx) error {
		if _, err := adminSessionHashTx(ctx, tx, actorID, sessionID); err != nil {
			return err
		}
		err := tx.row(ctx, `UPDATE users SET email_verified=TRUE
			WHERE id=$1 AND email=$2 AND NOT email_verified RETURNING id`, userID, email).Scan(&userID)
		if NoRow(err) {
			return ErrAccountChanged
		}
		return err
	})
}

type AdminEmailChange struct {
	ActorID           int
	SessionID         string
	ActorPasswordHash string `json:"-"`
	UserID            int
	OldEmail          string
	NewEmail          string
	MFAVersion        int64
}

func (s *SqliteStore) ChangeUserEmailBy(ctx context.Context, change AdminEmailChange) error {
	return changeUserEmailBy(ctx, s, change)
}

func (s *PgStore) ChangeUserEmailBy(ctx context.Context, change AdminEmailChange) error {
	return changeUserEmailBy(ctx, s, change)
}

func changeUserEmailBy(ctx context.Context, s transactionStore, change AdminEmailChange) error {
	return withAccountWrite(ctx, s, func(tx selectionTx) error {
		hash, err := adminSessionHashTx(ctx, tx, change.ActorID, change.SessionID)
		if err != nil {
			return err
		}
		if hash == "" || hash != change.ActorPasswordHash {
			return ErrNotAdmin
		}
		var email string
		if err := tx.row(ctx, `UPDATE users SET name=name WHERE id=$1 RETURNING email`, change.UserID).Scan(&email); err != nil {
			return err
		}
		next := canonicalEmail(change.NewEmail)
		if email != change.OldEmail || next == "" || next == canonicalEmail(email) {
			return ErrAccountChanged
		}
		if err := replaceEmailTx(ctx, tx, change.UserID, email, next, change.MFAVersion); err != nil {
			return err
		}
		return revokeUserSessionsTx(ctx, tx, change.UserID)
	})
}
