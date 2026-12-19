package db

import (
	"context"
	"strings"
	"time"
)

type AccountStore interface {
	UpdateUserDisplayName(ctx context.Context, userID int, displayName string) error
	EmailNotificationsEnabled(ctx context.Context, userID int) (bool, error)
	SetEmailNotificationsEnabled(ctx context.Context, userID int, enabled bool) error
	RenameOrganization(ctx context.Context, userID, orgID int, name string) error
}

func (s *SqliteStore) migrateAccounts(ctx context.Context) error {
	for _, stmt := range []string{
		`ALTER TABLE users ADD COLUMN email_notifications_enabled BOOLEAN NOT NULL DEFAULT TRUE`,
		`ALTER TABLE organizations ADD COLUMN updated_at TEXT`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	return nil
}

const (
	updateDisplayName  = `UPDATE users SET name=$1 WHERE id=$2 RETURNING id`
	getEmailPreference = `SELECT email_notifications_enabled FROM users WHERE id=$1`
	setEmailPreference = `UPDATE users SET email_notifications_enabled=$1 WHERE id=$2 RETURNING id`
	// Recheck the membership in the write to guard against a concurrent demotion.
	renameOrganization = `UPDATE organizations SET name=$1, updated_at=$2 WHERE id=$3
		AND EXISTS (SELECT 1 FROM organization_memberships WHERE organization_id=$3 AND user_id=$4 AND role='admin')
		RETURNING id`
)

func (s *SqliteStore) UpdateUserDisplayName(ctx context.Context, userID int, displayName string) error {
	return s.db.QueryRowContext(ctx, updateDisplayName, displayName, userID).Scan(&userID)
}

func (s *PgStore) UpdateUserDisplayName(ctx context.Context, userID int, displayName string) error {
	return s.queryRow(ctx, updateDisplayName, displayName, userID).Scan(&userID)
}

func (s *SqliteStore) EmailNotificationsEnabled(ctx context.Context, userID int) (bool, error) {
	var enabled bool
	err := s.db.QueryRowContext(ctx, getEmailPreference, userID).Scan(&enabled)
	return enabled, err
}

func (s *PgStore) EmailNotificationsEnabled(ctx context.Context, userID int) (bool, error) {
	var enabled bool
	err := s.queryRow(ctx, getEmailPreference, userID).Scan(&enabled)
	return enabled, err
}

func (s *SqliteStore) SetEmailNotificationsEnabled(ctx context.Context, userID int, enabled bool) error {
	return s.db.QueryRowContext(ctx, setEmailPreference, enabled, userID).Scan(&userID)
}

func (s *PgStore) SetEmailNotificationsEnabled(ctx context.Context, userID int, enabled bool) error {
	return s.queryRow(ctx, setEmailPreference, enabled, userID).Scan(&userID)
}

func (s *SqliteStore) RenameOrganization(ctx context.Context, userID, orgID int, name string) error {
	return s.db.QueryRowContext(ctx, renameOrganization, name, rfcNow(), orgID, userID).Scan(&orgID)
}

func (s *PgStore) RenameOrganization(ctx context.Context, userID, orgID int, name string) error {
	return s.queryRow(ctx, renameOrganization, name, time.Now().UTC(), orgID, userID).Scan(&orgID)
}
