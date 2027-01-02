package db

import (
	"context"
	_ "embed"
	"time"
)

//go:embed identity_sqlite.sql
var identitySQLite string

func (s *SqliteStore) migrateIdentity(ctx context.Context) error {
	return s.withTx(ctx, func(tx selectionTx) error { return tx.exec(ctx, identitySQLite) })
}

type LoginSession struct {
	ID                    string
	UserID                int
	Origin                string
	IPAddress, UserAgent  string
	LastUsedAt, ExpiresAt time.Time
}

type KeyInput struct {
	Name, TokenHash string
	ExpiresAt       *time.Time
}

type APIKey struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	Scopes     []string   `json:"scopes"`
}

type ServicePrincipal struct {
	ID           int64
	Organization OrgMembershipRow
}

type KeyPrincipal struct {
	UserID  int
	Service *ServicePrincipal
}

type IdentityStore interface {
	CreateSession(ctx context.Context, session LoginSession, refreshHash string) error
	ExchangeLegacyRefresh(ctx context.Context, session LoginSession, oldHash, newHash string) error
	UseSession(ctx context.Context, userID int, sid string) (*LoginSession, error)
	FindRefreshSession(ctx context.Context, refreshHash string) (*LoginSession, error)
	RotateSession(ctx context.Context, oldHash, newHash string, expiresAt time.Time) (*LoginSession, error)
	RenewSession(ctx context.Context, userID int, sid, newHash string, expiresAt time.Time) (*LoginSession, error)
	ListSessions(ctx context.Context, userID int) ([]LoginSession, error)
	RevokeSession(ctx context.Context, userID int, sid string) error
	RevokeRefresh(ctx context.Context, refreshHash string) error
	CreatePersonalKey(ctx context.Context, userID int, input KeyInput) (APIKey, error)
	ListPersonalKeys(ctx context.Context, userID int) ([]APIKey, error)
	RevokePersonalKey(ctx context.Context, userID int, id int64) error
	UseAPIKey(ctx context.Context, tokenHash string) (*KeyPrincipal, error)
}

func (s *SqliteStore) CreateSession(ctx context.Context, session LoginSession, refreshHash string) error {
	return createSession(ctx, s, session, refreshHash)
}

func (s *PgStore) CreateSession(ctx context.Context, session LoginSession, refreshHash string) error {
	return createSession(ctx, s, session, refreshHash)
}

func (s *SqliteStore) ExchangeLegacyRefresh(ctx context.Context, session LoginSession, oldHash, newHash string) error {
	return exchangeLegacyRefresh(ctx, s, session, oldHash, newHash)
}

func (s *PgStore) ExchangeLegacyRefresh(ctx context.Context, session LoginSession, oldHash, newHash string) error {
	return exchangeLegacyRefresh(ctx, s, session, oldHash, newHash)
}

func (s *SqliteStore) UseSession(ctx context.Context, userID int, sid string) (*LoginSession, error) {
	return useSession(ctx, s, userID, sid)
}

func (s *PgStore) UseSession(ctx context.Context, userID int, sid string) (*LoginSession, error) {
	return useSession(ctx, s, userID, sid)
}

func (s *SqliteStore) FindRefreshSession(ctx context.Context, refreshHash string) (*LoginSession, error) {
	return findRefreshSession(ctx, s, refreshHash)
}

func (s *PgStore) FindRefreshSession(ctx context.Context, refreshHash string) (*LoginSession, error) {
	return findRefreshSession(ctx, s, refreshHash)
}

func (s *SqliteStore) RotateSession(ctx context.Context, oldHash, newHash string, expiresAt time.Time) (*LoginSession, error) {
	return rotateSession(ctx, s, oldHash, newHash, expiresAt)
}

func (s *PgStore) RotateSession(ctx context.Context, oldHash, newHash string, expiresAt time.Time) (*LoginSession, error) {
	return rotateSession(ctx, s, oldHash, newHash, expiresAt)
}

func (s *SqliteStore) RenewSession(ctx context.Context, userID int, sid, newHash string, expiresAt time.Time) (*LoginSession, error) {
	return renewSession(ctx, s, userID, sid, newHash, expiresAt)
}

func (s *PgStore) RenewSession(ctx context.Context, userID int, sid, newHash string, expiresAt time.Time) (*LoginSession, error) {
	return renewSession(ctx, s, userID, sid, newHash, expiresAt)
}

func (s *SqliteStore) ListSessions(ctx context.Context, userID int) ([]LoginSession, error) {
	return listSessions(ctx, s, userID)
}

func (s *PgStore) ListSessions(ctx context.Context, userID int) ([]LoginSession, error) {
	return listSessions(ctx, s, userID)
}

func (s *SqliteStore) RevokeSession(ctx context.Context, userID int, sid string) error {
	return revokeSession(ctx, s, userID, sid)
}

func (s *PgStore) RevokeSession(ctx context.Context, userID int, sid string) error {
	return revokeSession(ctx, s, userID, sid)
}

func (s *SqliteStore) RevokeRefresh(ctx context.Context, refreshHash string) error {
	return revokeRefresh(ctx, s, refreshHash)
}

func (s *PgStore) RevokeRefresh(ctx context.Context, refreshHash string) error {
	return revokeRefresh(ctx, s, refreshHash)
}

func (s *SqliteStore) CreatePersonalKey(ctx context.Context, userID int, input KeyInput) (APIKey, error) {
	return createPersonalKey(ctx, s, userID, input)
}

func (s *PgStore) CreatePersonalKey(ctx context.Context, userID int, input KeyInput) (APIKey, error) {
	return createPersonalKey(ctx, s, userID, input)
}

func (s *SqliteStore) ListPersonalKeys(ctx context.Context, userID int) ([]APIKey, error) {
	return listPersonalKeys(ctx, s, userID)
}

func (s *PgStore) ListPersonalKeys(ctx context.Context, userID int) ([]APIKey, error) {
	return listPersonalKeys(ctx, s, userID)
}

func (s *SqliteStore) RevokePersonalKey(ctx context.Context, userID int, id int64) error {
	return revokePersonalKey(ctx, s, userID, id)
}

func (s *PgStore) RevokePersonalKey(ctx context.Context, userID int, id int64) error {
	return revokePersonalKey(ctx, s, userID, id)
}

func (s *SqliteStore) UseAPIKey(ctx context.Context, tokenHash string) (*KeyPrincipal, error) {
	return useAPIKey(ctx, s, tokenHash)
}

func (s *PgStore) UseAPIKey(ctx context.Context, tokenHash string) (*KeyPrincipal, error) {
	return useAPIKey(ctx, s, tokenHash)
}
