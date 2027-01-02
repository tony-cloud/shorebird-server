package db

import (
	"context"
	"time"
)

const sessionColumns = `id,user_id,origin,ip_address,user_agent,last_used_ms,expires_ms`

func scanSession(row scanRow) (LoginSession, error) {
	var session LoginSession
	var used, expires int64
	err := row.Scan(&session.ID, &session.UserID, &session.Origin, &session.IPAddress, &session.UserAgent, &used, &expires)
	session.LastUsedAt = time.UnixMilli(used).UTC()
	session.ExpiresAt = time.UnixMilli(expires).UTC()
	return session, err
}

func createSession(ctx context.Context, s transactionStore, session LoginSession, refreshHash string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		return createSessionTx(ctx, tx, session, refreshHash)
	})
}

func exchangeLegacyRefresh(ctx context.Context, s transactionStore, session LoginSession, oldHash, newHash string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		// Lock the user before the token, in the same order as email recovery.
		if err := tx.row(ctx, `UPDATE users SET name=name WHERE id=$1 RETURNING id`, session.UserID).Scan(&session.UserID); err != nil {
			return err
		}
		// Revocation can remove a consumed legacy token before session issuance.
		// Claim that row and issue the session in the same transaction.
		if err := tx.row(ctx, `DELETE FROM account_tokens WHERE user_id=$1 AND token_hash=$2
			AND token_type='refresh' AND used_at IS NOT NULL RETURNING user_id`, session.UserID, oldHash).Scan(&session.UserID); err != nil {
			return err
		}
		session.Origin = "legacy"
		return createSessionTx(ctx, tx, session, newHash)
	})
}

func createSessionTx(ctx context.Context, tx selectionTx, session LoginSession, refreshHash string) error {
	if session.LastUsedAt.IsZero() {
		session.LastUsedAt = time.Now()
	}
	return tx.exec(ctx, `INSERT INTO auth_sessions (`+sessionColumns+`,refresh_hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''))`,
		session.ID, session.UserID, session.Origin, session.IPAddress, session.UserAgent,
		session.LastUsedAt.UnixMilli(), session.ExpiresAt.UnixMilli(), refreshHash)
}

func querySession(ctx context.Context, s transactionStore, query string, args ...any) (*LoginSession, error) {
	var session LoginSession
	err := s.withTx(ctx, func(tx selectionTx) error {
		var err error
		session, err = scanSession(tx.row(ctx, query, args...))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &session, nil
}

func findRefreshSession(ctx context.Context, s transactionStore, refreshHash string) (*LoginSession, error) {
	return querySession(ctx, s, "SELECT "+sessionColumns+" FROM auth_sessions WHERE refresh_hash=$1 AND expires_ms>$2",
		refreshHash, time.Now().UnixMilli())
}

// Recheck the credential and expiry in the write because another request can
// rotate or revoke the session after the read-only lookup.
func updateSession(ctx context.Context, s transactionStore, query string, args ...any) (*LoginSession, error) {
	return querySession(ctx, s, query+" RETURNING "+sessionColumns, args...)
}

func useSession(ctx context.Context, s transactionStore, userID int, sid string) (*LoginSession, error) {
	return updateSession(ctx, s, `UPDATE auth_sessions SET last_used_ms=$1
        WHERE user_id=$2 AND id=$3 AND expires_ms>$1`, time.Now().UnixMilli(), userID, sid)
}

const refreshSessionSQL = `UPDATE auth_sessions SET last_used_ms=$1,refresh_hash=NULLIF($2,''),expires_ms=$3
    WHERE expires_ms>$1 AND `

func rotateSession(ctx context.Context, s transactionStore, oldHash, newHash string, expiresAt time.Time) (*LoginSession, error) {
	return updateSession(ctx, s, refreshSessionSQL+"refresh_hash=$4", time.Now().UnixMilli(), newHash, expiresAt.UnixMilli(), oldHash)
}

func renewSession(ctx context.Context, s transactionStore, userID int, sid, newHash string, expiresAt time.Time) (*LoginSession, error) {
	return updateSession(ctx, s, refreshSessionSQL+"user_id=$4 AND id=$5", time.Now().UnixMilli(), newHash, expiresAt.UnixMilli(), userID, sid)
}

func listSessions(ctx context.Context, s transactionStore, userID int) ([]LoginSession, error) {
	sessions := []LoginSession{}
	err := s.withTx(ctx, func(tx selectionTx) error {
		rows, err := tx.rows(ctx, "SELECT "+sessionColumns+` FROM auth_sessions
            WHERE user_id=$1 AND expires_ms>$2 ORDER BY last_used_ms DESC,id`, userID, time.Now().UnixMilli())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			session, err := scanSession(rows)
			if err != nil {
				return err
			}
			sessions = append(sessions, session)
		}
		return rows.Err()
	})
	return sessions, err
}

func revokeSession(ctx context.Context, s transactionStore, userID int, sid string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		return tx.row(ctx, `DELETE FROM auth_sessions WHERE user_id=$1 AND id=$2 AND expires_ms>$3 RETURNING id`,
			userID, sid, time.Now().UnixMilli()).Scan(&sid)
	})
}

func revokeRefresh(ctx context.Context, s transactionStore, refreshHash string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		if err := tx.exec(ctx, "DELETE FROM auth_sessions WHERE refresh_hash=$1", refreshHash); err != nil {
			return err
		}
		return tx.exec(ctx, `DELETE FROM account_tokens WHERE token_hash=$1 AND token_type='refresh' AND used_at IS NULL`, refreshHash)
	})
}
