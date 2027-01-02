package db

import (
	"context"
	_ "embed"
	"errors"
	"strings"
	"time"
)

//go:embed account_security_sqlite.sql
var accountSecuritySQLite string

func (s *SqliteStore) migrateAccountSecurity(ctx context.Context) error {
	return s.withTx(ctx, func(tx selectionTx) error { return tx.exec(ctx, accountSecuritySQLite) })
}

type AccountSecurityStore interface {
	UpdateUserPasswordIfCurrent(ctx context.Context, userID int, expectedHash, newHash string) error
	SetUserAdminBy(ctx context.Context, actorID, userID int, isAdmin bool) error
	ChangeUserEmail(ctx context.Context, userID int, oldEmail, passwordHash, newEmail string, expectedMFAVersion int64) error
	ChangeUserEmailBy(ctx context.Context, change AdminEmailChange) error
	MarkUserEmailVerifiedBy(ctx context.Context, actorID int, sessionID string, userID int, email string) error
	CreateEmailToken(ctx context.Context, userID int, email, tokenHash, tokenType string, expiresAt time.Time) error
	VerifyEmailWithToken(ctx context.Context, tokenHash string) error
	ResetPasswordWithToken(ctx context.Context, tokenHash, passwordHash string) error
	LinkSSOUserByEmail(ctx context.Context, issuer, subject string, userID int, email string) error
	CreateInvitation(ctx context.Context, email, tokenHash string, invitedBy int, expiresAt time.Time) error
	RevokeInvitation(ctx context.Context, tokenHash string) error
	AcceptInvitation(ctx context.Context, tokenHash, name, passwordHash string) (string, error)
	GetSSOUserID(ctx context.Context, issuer, subject string) (int, error)
	LinkSSOUser(ctx context.Context, issuer, subject string, userID int) error
	GetMFA(ctx context.Context, userID int) (MFAState, error)
	SaveMFA(ctx context.Context, userID int, state MFAState) error
	ResetMFA(ctx context.Context, userID int, version int64) error
}

type MFAState struct {
	Version            int64
	EmailEnabled       bool
	PasskeysJSON       string `json:"-"`
	RecoveryHashesJSON string `json:"-"`
}

var ErrMFAConflict = errors.New("MFA state changed")

func canonicalEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// Both engines trim only ASCII spaces by default. Include the Unicode
// White_Space characters that strings.TrimSpace removes from legacy addresses.
const emailWhitespace = " \t\n\v\f\r\u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
const canonicalEmailSQL = "lower(trim(email,'" + emailWhitespace + "'))"

// New accounts use canonical addresses so the users.email constraint also covers concurrent inserts.
// Legacy accounts retain their spelling. Only an exact match can disambiguate older duplicates.
const createUserSQL = `INSERT INTO users (email,name,password_hash,email_verified,is_admin)
	SELECT $1,$2,$3,FALSE,NOT EXISTS (SELECT 1 FROM users)
	WHERE NOT EXISTS (SELECT 1 FROM users WHERE ` + canonicalEmailSQL + `=$1)
	RETURNING id`

const getUserByEmailSQL = `SELECT id,email,name,password_hash,email_verified,is_admin,must_change_password,auth_provider,created_at
	FROM users WHERE id=COALESCE(
		(SELECT id FROM users WHERE email=$1),
		(SELECT MIN(id) FROM users WHERE ` + canonicalEmailSQL + `=$2 HAVING COUNT(*)=1)
	)`

func scanUserByEmail(row scanRow) (*UserRow, error) {
	var u UserRow
	if err := row.Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.EmailVerified, &u.IsAdmin,
		&u.MustChangePassword, &u.AuthProvider, &u.CreatedAt); err != nil {
		return nil, err
	}
	return &u, nil
}

func createUser(ctx context.Context, s transactionStore, email, name, passwordHash string) (int, error) {
	var id int
	err := withAccountWrite(ctx, s, func(tx selectionTx) error {
		return tx.row(ctx, createUserSQL, canonicalEmail(email), name, passwordHash).Scan(&id)
	})
	return id, err
}

func ensureDefaultAdmin(ctx context.Context, s transactionStore, email, name, passwordHash string) (bool, error) {
	var created bool
	err := withAccountWrite(ctx, s, func(tx selectionTx) error {
		var id int
		err := tx.row(ctx, `INSERT INTO users (email,name,password_hash,email_verified,is_admin,must_change_password,auth_provider)
			SELECT $1,$2,$3,TRUE,TRUE,TRUE,'password' WHERE NOT EXISTS (SELECT 1 FROM users)
			ON CONFLICT (email) DO NOTHING RETURNING id`, canonicalEmail(email), name, passwordHash).Scan(&id)
		if NoRow(err) {
			return nil
		}
		if err != nil {
			return err
		}
		created = true
		return createUserOrganization(ctx, tx, id, name)
	})
	return created && err == nil, err
}

func createUserOrganization(ctx context.Context, tx selectionTx, userID int, name string) error {
	var orgID int
	if err := tx.row(ctx, `INSERT INTO organizations (name,type) VALUES ($1,'team') RETURNING id`,
		name+"'s Org").Scan(&orgID); err != nil {
		return err
	}
	return tx.exec(ctx, `INSERT INTO organization_memberships (user_id,organization_id,role)
		VALUES ($1,$2,'admin')`, userID, orgID)
}

func (s *SqliteStore) CreateInvitation(ctx context.Context, email, tokenHash string, invitedBy int, expiresAt time.Time) error {
	return createInvitation(ctx, s, email, tokenHash, invitedBy, expiresAt)
}

func (s *PgStore) CreateInvitation(ctx context.Context, email, tokenHash string, invitedBy int, expiresAt time.Time) error {
	return createInvitation(ctx, s, email, tokenHash, invitedBy, expiresAt)
}

func createInvitation(ctx context.Context, s transactionStore, email, tokenHash string, invitedBy int, expiresAt time.Time) error {
	email = canonicalEmail(email)
	return withAccountWrite(ctx, s, func(tx selectionTx) error {
		return tx.row(ctx, `INSERT INTO account_invitations (email,token_hash,invited_by,expires_ms)
			SELECT $1,$2,$3,$4 WHERE NOT EXISTS (SELECT 1 FROM users WHERE `+canonicalEmailSQL+`=$1)
				AND EXISTS (SELECT 1 FROM users WHERE id=$3 AND is_admin)
			ON CONFLICT (email) DO UPDATE SET token_hash=excluded.token_hash,
				invited_by=excluded.invited_by, expires_ms=excluded.expires_ms
			RETURNING email`, email, tokenHash, invitedBy, expiresAt.UnixMilli()).Scan(&email)
	})
}

func (s *SqliteStore) RevokeInvitation(ctx context.Context, tokenHash string) error {
	return revokeInvitation(ctx, s, tokenHash)
}

func (s *PgStore) RevokeInvitation(ctx context.Context, tokenHash string) error {
	return revokeInvitation(ctx, s, tokenHash)
}

func revokeInvitation(ctx context.Context, s transactionStore, tokenHash string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		return tx.exec(ctx, "DELETE FROM account_invitations WHERE token_hash=$1", tokenHash)
	})
}

func (s *SqliteStore) AcceptInvitation(ctx context.Context, tokenHash, name, passwordHash string) (string, error) {
	return acceptInvitation(ctx, s, tokenHash, name, passwordHash)
}

func (s *PgStore) AcceptInvitation(ctx context.Context, tokenHash, name, passwordHash string) (string, error) {
	return acceptInvitation(ctx, s, tokenHash, name, passwordHash)
}

func acceptInvitation(ctx context.Context, s transactionStore, tokenHash, name, passwordHash string) (string, error) {
	var email string
	err := withAccountWrite(ctx, s, func(tx selectionTx) error {
		if err := tx.row(ctx, `DELETE FROM account_invitations WHERE token_hash=$1 AND expires_ms>$2
			RETURNING email`, tokenHash, time.Now().UnixMilli()).Scan(&email); err != nil {
			return err
		}
		// An account may have been created while the invitation was in transit.
		var userID int
		if err := tx.row(ctx, `INSERT INTO users (email,name,password_hash,email_verified,is_admin)
			SELECT $1,$2,$3,TRUE,FALSE WHERE NOT EXISTS (SELECT 1 FROM users WHERE `+canonicalEmailSQL+`=$1)
			ON CONFLICT (email) DO NOTHING RETURNING id`, email, name, passwordHash).Scan(&userID); err != nil {
			return err
		}
		return createUserOrganization(ctx, tx, userID, name)
	})
	if err != nil {
		return "", err
	}
	return email, nil
}

func (s *SqliteStore) GetMFA(ctx context.Context, userID int) (MFAState, error) {
	return getMFA(ctx, s, userID)
}

func (s *PgStore) GetMFA(ctx context.Context, userID int) (MFAState, error) {
	return getMFA(ctx, s, userID)
}

func getMFA(ctx context.Context, s transactionStore, userID int) (MFAState, error) {
	var state MFAState
	err := s.withTx(ctx, func(tx selectionTx) error {
		return tx.row(ctx, `SELECT version,email_enabled,passkeys_json,recovery_hashes_json
			FROM account_mfa WHERE user_id=$1`, userID).Scan(&state.Version, &state.EmailEnabled,
			&state.PasskeysJSON, &state.RecoveryHashesJSON)
	})
	if NoRow(err) {
		return MFAState{PasskeysJSON: "[]", RecoveryHashesJSON: "[]"}, nil
	}
	return state, err
}

func (s *SqliteStore) SaveMFA(ctx context.Context, userID int, state MFAState) error {
	return saveMFA(ctx, s, userID, state)
}

func (s *PgStore) SaveMFA(ctx context.Context, userID int, state MFAState) error {
	return saveMFA(ctx, s, userID, state)
}

func saveMFA(ctx context.Context, s transactionStore, userID int, state MFAState) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		return saveMFATx(ctx, tx, userID, state)
	})
}

func saveMFATx(ctx context.Context, tx selectionTx, userID int, state MFAState) error {
	if state.PasskeysJSON == "" {
		state.PasskeysJSON = "[]"
	}
	if state.RecoveryHashesJSON == "" {
		state.RecoveryHashesJSON = "[]"
	}
	// Keep the version even after all factors are removed so a stale write cannot restore them.
	args := []any{state.EmailEnabled, state.PasskeysJSON, state.RecoveryHashesJSON, userID}
	query := `INSERT INTO account_mfa (email_enabled,passkeys_json,recovery_hashes_json,user_id,version)
		VALUES ($1,$2,$3,$4,1) ON CONFLICT (user_id) DO NOTHING RETURNING version`
	if state.Version != 0 {
		query = `UPDATE account_mfa SET email_enabled=$1,passkeys_json=$2,recovery_hashes_json=$3,
			version=version+1 WHERE user_id=$4 AND version=$5 RETURNING version`
		args = append(args, state.Version)
	}
	err := tx.row(ctx, query, args...).Scan(&state.Version)
	if NoRow(err) {
		return ErrMFAConflict
	}
	return err
}

func (s *SqliteStore) ResetMFA(ctx context.Context, userID int, version int64) error {
	return resetMFA(ctx, s, userID, version)
}

func (s *PgStore) ResetMFA(ctx context.Context, userID int, version int64) error {
	return resetMFA(ctx, s, userID, version)
}

func resetMFA(ctx context.Context, s transactionStore, userID int, version int64) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		if err := saveMFATx(ctx, tx, userID, MFAState{Version: version}); err != nil {
			return err
		}
		return revokeUserSessionsTx(ctx, tx, userID)
	})
}

func revokeUserSessionsTx(ctx context.Context, tx selectionTx, userID int) error {
	// Wait for any in-flight legacy exchange before deleting the resulting session.
	if err := tx.exec(ctx, "DELETE FROM account_tokens WHERE user_id=$1 AND token_type='refresh'", userID); err != nil {
		return err
	}
	return tx.exec(ctx, "DELETE FROM auth_sessions WHERE user_id=$1", userID)
}

func (s *SqliteStore) GetSSOUserID(ctx context.Context, issuer, subject string) (int, error) {
	return getSSOUserID(ctx, s, issuer, subject)
}

func (s *PgStore) GetSSOUserID(ctx context.Context, issuer, subject string) (int, error) {
	return getSSOUserID(ctx, s, issuer, subject)
}

func getSSOUserID(ctx context.Context, s transactionStore, issuer, subject string) (int, error) {
	var id int
	err := s.withTx(ctx, func(tx selectionTx) error {
		return tx.row(ctx, `SELECT user_id FROM account_sso_links WHERE issuer=$1 AND subject=$2`,
			issuer, subject).Scan(&id)
	})
	return id, err
}

func (s *SqliteStore) LinkSSOUser(ctx context.Context, issuer, subject string, userID int) error {
	return linkSSOUser(ctx, s, issuer, subject, userID, nil)
}

func (s *PgStore) LinkSSOUser(ctx context.Context, issuer, subject string, userID int) error {
	return linkSSOUser(ctx, s, issuer, subject, userID, nil)
}

func (s *SqliteStore) LinkSSOUserByEmail(ctx context.Context, issuer, subject string, userID int, email string) error {
	return linkSSOUser(ctx, s, issuer, subject, userID, &email)
}

func (s *PgStore) LinkSSOUserByEmail(ctx context.Context, issuer, subject string, userID int, email string) error {
	return linkSSOUser(ctx, s, issuer, subject, userID, &email)
}

func linkSSOUser(ctx context.Context, s transactionStore, issuer, subject string, userID int, email *string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		if email != nil {
			if err := tx.row(ctx, `UPDATE users SET name=name WHERE id=$1 AND email=$2 AND email_verified RETURNING id`,
				userID, *email).Scan(&userID); err != nil {
				return err
			}
		}
		if err := tx.exec(ctx, `INSERT INTO account_sso_links (issuer,subject,user_id)
			VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, issuer, subject, userID); err != nil {
			return err
		}
		// Repeating the same binding succeeds. Neither side can be reassigned.
		return tx.row(ctx, `SELECT user_id FROM account_sso_links
			WHERE issuer=$1 AND subject=$2 AND user_id=$3`, issuer, subject, userID).Scan(&userID)
	})
}
