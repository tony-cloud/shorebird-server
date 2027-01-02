package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var (
	ErrAccountChanged  = errors.New("account changed")
	ErrEmailInUse      = errors.New("email already in use")
	ErrNotAdmin        = errors.New("server administrator required")
	ErrUnverifiedAdmin = errors.New("administrator must have a verified email")
	ErrLastAdmin       = errors.New("at least one verified server administrator must remain")
)

// Account creation, address ownership and admin counts span multiple rows.
// Lock the same seeded row before reading any of them, even on an empty server.
// Starting with a write also avoids a SQLite read-to-write lock upgrade.
func withAccountWrite(ctx context.Context, s transactionStore, fn func(selectionTx) error) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		var key string
		if err := tx.row(ctx, `UPDATE settings SET value=value WHERE key='registration_enabled' RETURNING key`).Scan(&key); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (s *SqliteStore) SetUserAdminBy(ctx context.Context, actorID, userID int, isAdmin bool) error {
	return setUserAdmin(ctx, s, &actorID, userID, isAdmin)
}

func (s *PgStore) SetUserAdminBy(ctx context.Context, actorID, userID int, isAdmin bool) error {
	return setUserAdmin(ctx, s, &actorID, userID, isAdmin)
}

func setUserAdmin(ctx context.Context, s transactionStore, actorID *int, userID int, isAdmin bool) error {
	return withAccountWrite(ctx, s, func(tx selectionTx) error {
		if actorID != nil {
			var allowed bool
			if err := tx.row(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id=$1 AND is_admin AND email_verified)`, *actorID).Scan(&allowed); err != nil {
				return err
			}
			if !allowed {
				return ErrNotAdmin
			}
		}
		var current, verified bool
		if err := tx.row(ctx, `SELECT is_admin,email_verified FROM users WHERE id=$1`, userID).Scan(&current, &verified); err != nil {
			return err
		}
		if isAdmin && !verified {
			return ErrUnverifiedAdmin
		}
		if current == isAdmin {
			return nil
		}
		if !isAdmin {
			var other bool
			if err := tx.row(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id<>$1 AND is_admin AND email_verified)`, userID).Scan(&other); err != nil {
				return err
			}
			if !other {
				return ErrLastAdmin
			}
		}
		return tx.exec(ctx, `UPDATE users SET is_admin=$1 WHERE id=$2`, isAdmin, userID)
	})
}

func (s *SqliteStore) ChangeUserEmail(ctx context.Context, userID int, oldEmail, passwordHash, newEmail string, expectedMFAVersion int64) error {
	return changeUserEmail(ctx, s, userID, oldEmail, passwordHash, newEmail, expectedMFAVersion)
}

func (s *PgStore) ChangeUserEmail(ctx context.Context, userID int, oldEmail, passwordHash, newEmail string, expectedMFAVersion int64) error {
	return changeUserEmail(ctx, s, userID, oldEmail, passwordHash, newEmail, expectedMFAVersion)
}

func changeUserEmail(ctx context.Context, s transactionStore, userID int, oldEmail, passwordHash, newEmail string, expectedMFAVersion int64) error {
	newEmail = canonicalEmail(newEmail)
	return withAccountWrite(ctx, s, func(tx selectionTx) error {
		var email, hash string
		var verified bool
		if err := tx.row(ctx, `UPDATE users SET name=name WHERE id=$1 RETURNING email,password_hash,email_verified`,
			userID).Scan(&email, &hash, &verified); err != nil {
			return err
		}
		if !verified || email != oldEmail || hash != passwordHash || newEmail == "" {
			return ErrAccountChanged
		}
		return replaceEmailTx(ctx, tx, userID, oldEmail, newEmail, expectedMFAVersion)
	})
}

// withAccountWrite serializes claims while we check legacy spellings. SQLite
// lower() handles only ASCII and PostgreSQL uses the database locale. Only an
// exact match or an address containing uppercase, whitespace or non-ASCII
// characters can collide with the canonical address.
func checkEmailAvailableTx(ctx context.Context, tx selectionTx, email string) error {
	legacy := `email GLOB '*[A-Z]*' OR email GLOB '*[^!-~]*'`
	if _, pg := tx.(pgSelectionTx); pg {
		legacy = `email COLLATE "C" ~ '[A-Z]|[^!-~]'`
	}
	rows, err := tx.rows(ctx, `SELECT email FROM users WHERE email=$1 OR `+legacy, email)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var stored string
		if err := rows.Scan(&stored); err != nil {
			return err
		}
		if canonicalEmail(stored) == email {
			return ErrEmailInUse
		}
	}
	return rows.Err()
}

func replaceEmailTx(ctx context.Context, tx selectionTx, userID int, oldEmail, newEmail string, expectedMFAVersion int64) error {
	var err error
	// Invalidate pending challenges and stale enrollment writes without replacing any factor.
	if expectedMFAVersion == 0 {
		err = saveMFATx(ctx, tx, userID, MFAState{})
	} else {
		err = tx.row(ctx, `UPDATE account_mfa SET version=version+1 WHERE user_id=$1 AND version=$2 RETURNING version`,
			userID, expectedMFAVersion).Scan(&expectedMFAVersion)
	}
	if NoRow(err) || errors.Is(err, ErrMFAConflict) {
		return ErrAccountChanged
	}
	if err != nil {
		return err
	}
	if err := checkEmailAvailableTx(ctx, tx, newEmail); err != nil {
		return err
	}
	if err := tx.exec(ctx, `UPDATE users SET email=$1,email_verified=TRUE WHERE id=$2`, newEmail, userID); err != nil {
		return err
	}
	if err := tx.exec(ctx, `DELETE FROM account_tokens WHERE user_id=$1 AND token_type IN ('email_verification','password_reset')`, userID); err != nil {
		return err
	}
	return tx.exec(ctx, `DELETE FROM account_invitations WHERE email IN ($1,$2)`, canonicalEmail(oldEmail), newEmail)
}

func (s *SqliteStore) CreateEmailToken(ctx context.Context, userID int, email, tokenHash, tokenType string, expiresAt time.Time) error {
	return createEmailToken(ctx, s, userID, email, tokenHash, tokenType, ShorebirdTime{Time: expiresAt.UTC()})
}

func (s *PgStore) CreateEmailToken(ctx context.Context, userID int, email, tokenHash, tokenType string, expiresAt time.Time) error {
	return createEmailToken(ctx, s, userID, email, tokenHash, tokenType, expiresAt.UTC())
}

func createEmailToken(ctx context.Context, s transactionStore, userID int, email, tokenHash, tokenType string, expiresAt any) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		if err := tx.row(ctx, `UPDATE users SET name=name WHERE id=$1 AND email=$2 RETURNING id`, userID, email).Scan(&userID); err != nil {
			return err
		}
		return tx.exec(ctx, `INSERT INTO account_tokens (user_id,token_hash,token_type,expires_at) VALUES ($1,$2,$3,$4)`,
			userID, tokenHash, tokenType, expiresAt)
	})
}

func (s *SqliteStore) VerifyEmailWithToken(ctx context.Context, tokenHash string) error {
	return applyEmailToken(ctx, s, tokenHash, "email_verification", "")
}

func (s *PgStore) VerifyEmailWithToken(ctx context.Context, tokenHash string) error {
	return applyEmailToken(ctx, s, tokenHash, "email_verification", "")
}

func (s *SqliteStore) ResetPasswordWithToken(ctx context.Context, tokenHash, passwordHash string) error {
	return applyEmailToken(ctx, s, tokenHash, "password_reset", passwordHash)
}

func (s *PgStore) ResetPasswordWithToken(ctx context.Context, tokenHash, passwordHash string) error {
	return applyEmailToken(ctx, s, tokenHash, "password_reset", passwordHash)
}

func applyEmailToken(ctx context.Context, s transactionStore, tokenHash, tokenType, passwordHash string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		// Lock the user first, then recheck the token. A concurrent address change
		// may have deleted it while this transaction waited for the user lock.
		var userID int
		if err := tx.row(ctx, `UPDATE users SET name=name WHERE id=(
			SELECT user_id FROM account_tokens WHERE token_hash=$1 AND token_type=$2 AND used_at IS NULL
		) RETURNING id`, tokenHash, tokenType).Scan(&userID); err != nil {
			return err
		}
		var expiry ShorebirdTime
		if err := tx.row(ctx, `UPDATE account_tokens SET used_at=CURRENT_TIMESTAMP
			WHERE token_hash=$1 AND token_type=$2 AND user_id=$3 AND used_at IS NULL RETURNING expires_at`,
			tokenHash, tokenType, userID).Scan(&expiry); err != nil {
			return err
		}
		if !expiry.After(time.Now()) {
			return sql.ErrNoRows
		}
		if tokenType == "email_verification" {
			return tx.exec(ctx, `UPDATE users SET email_verified=TRUE WHERE id=$1`, userID)
		}
		return updateUserPasswordTx(ctx, tx, userID, passwordHash, nil)
	})
}

func (s *SqliteStore) UpdateUserPasswordIfCurrent(ctx context.Context, userID int, expectedHash, newHash string) error {
	return updateUserPassword(ctx, s, userID, newHash, &expectedHash)
}

func (s *PgStore) UpdateUserPasswordIfCurrent(ctx context.Context, userID int, expectedHash, newHash string) error {
	return updateUserPassword(ctx, s, userID, newHash, &expectedHash)
}

func updateUserPassword(ctx context.Context, s transactionStore, userID int, passwordHash string, expectedHash *string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		return updateUserPasswordTx(ctx, tx, userID, passwordHash, expectedHash)
	})
}

func updateUserPasswordTx(ctx context.Context, tx selectionTx, userID int, passwordHash string, expectedHash *string) error {
	query := `UPDATE users SET password_hash=$1,must_change_password=FALSE WHERE id=$2`
	args := []any{passwordHash, userID}
	if expectedHash != nil {
		query += ` AND password_hash=$3`
		args = append(args, *expectedHash)
	}
	err := tx.row(ctx, query+" RETURNING id", args...).Scan(&userID)
	if expectedHash != nil && NoRow(err) {
		if err := tx.row(ctx, `SELECT id FROM users WHERE id=$1`, userID).Scan(&userID); err != nil {
			return err
		}
		return ErrAccountChanged
	}
	if err != nil {
		return err
	}
	// A factor enrollment approved with the old password can no longer commit.
	return tx.exec(ctx, `INSERT INTO account_mfa (user_id,version,email_enabled,passkeys_json,recovery_hashes_json)
		VALUES ($1,1,FALSE,'[]','[]') ON CONFLICT (user_id) DO UPDATE SET version=account_mfa.version+1`, userID)
}
