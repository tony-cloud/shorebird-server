package db

import (
	"context"
	"database/sql"
	_ "embed"
	"strings"
	"time"
)

//go:embed github_actions_sqlite.sql
var githubActionsSQLite string

func (s *SqliteStore) migrateGitHubActions(ctx context.Context) error {
	return s.withTx(ctx, func(tx selectionTx) error { return tx.exec(ctx, githubActionsSQLite) })
}

const GitHubActionsLifetime = 15 * time.Minute

// GitHubActionsExchange contains verified job claims and digests of the
// issuer-scoped token ID and the new opaque bearer.
type GitHubActionsExchange struct {
	OrganizationID              int
	Audience                    string
	OwnerID                     int64
	Owner, Repository, Workflow string
	Environment, Ref            string
	ReplayHash, TokenHash       string
	SubjectExpiresAt            time.Time
}

type GitHubActionsStore interface {
	ExchangeGitHubActions(ctx context.Context, in GitHubActionsExchange) error
	UseGitHubActionsToken(ctx context.Context, tokenHash, audience string) (*ServicePrincipal, error)
}

func (s *SqliteStore) ExchangeGitHubActions(ctx context.Context, in GitHubActionsExchange) error {
	return exchangeGitHubActions(ctx, s, in)
}

func (s *PgStore) ExchangeGitHubActions(ctx context.Context, in GitHubActionsExchange) error {
	return exchangeGitHubActions(ctx, s, in)
}

func (s *SqliteStore) UseGitHubActionsToken(ctx context.Context, tokenHash, audience string) (*ServicePrincipal, error) {
	return useGitHubActionsToken(ctx, s, tokenHash, audience)
}

func (s *PgStore) UseGitHubActionsToken(ctx context.Context, tokenHash, audience string) (*ServicePrincipal, error) {
	return useGitHubActionsToken(ctx, s, tokenHash, audience)
}

func (rule GithubRule) matchesJob(in GitHubActionsExchange) bool {
	if !strings.EqualFold(rule.Owner, in.Owner) || !strings.EqualFold(rule.Repository, in.Repository) ||
		rule.Workflow != in.Workflow || (rule.Environment != nil && !strings.EqualFold(*rule.Environment, in.Environment)) {
		return false
	}
	if rule.Ref == nil {
		return true
	}
	if prefix, wildcard := strings.CutSuffix(*rule.Ref, "*"); wildcard {
		return strings.HasPrefix(in.Ref, prefix)
	}
	return in.Ref == *rule.Ref
}

func githubActionsRule(ctx context.Context, tx selectionTx, in GitHubActionsExchange) (int64, int64, error) {
	rows, err := tx.rows(ctx, `SELECT r.account_id,r.id,r.repository_owner,r.repository_name,r.workflow_path,r.environment,r.ref_pattern
        FROM service_account_trust_rules r JOIN service_accounts a ON a.id=r.account_id
        WHERE a.organization_id=$1 AND r.repository_owner_id=$2 ORDER BY r.id`, in.OrganizationID, in.OwnerID)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()

	var accountID, ruleID int64
	for rows.Next() {
		var account, id int64
		var rule GithubRule
		if err := rows.Scan(&account, &id, &rule.Owner, &rule.Repository, &rule.Workflow, &rule.Environment, &rule.Ref); err != nil {
			return 0, 0, err
		}
		if !rule.matchesJob(in) {
			continue
		}
		// Bind the oldest matching rule only if all matches name one account.
		if ruleID == 0 {
			accountID, ruleID = account, id
		} else if accountID != account {
			return 0, 0, sql.ErrNoRows
		}
	}
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if ruleID == 0 {
		return 0, 0, sql.ErrNoRows
	}
	return accountID, ruleID, nil
}

func exchangeGitHubActions(ctx context.Context, s transactionStore, in GitHubActionsExchange) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		// Write first so SQLite never needs to upgrade a deferred read lock.
		if err := tx.exec(ctx, `DELETE FROM github_actions_grants WHERE replay_until_ms<=$1 AND expires_ms<=$1`, time.Now().UnixMilli()); err != nil {
			return err
		}
		account, rule, err := githubActionsRule(ctx, tx, in)
		if err != nil {
			return err
		}
		// Lock the account before the rule, in the same order as account deletion.
		if err := tx.row(ctx, `UPDATE service_accounts SET last_auth_at=CURRENT_TIMESTAMP
            WHERE id=$1 AND organization_id=$2 RETURNING id`, account, in.OrganizationID).Scan(&account); err != nil {
			return err
		}
		if err := tx.row(ctx, `UPDATE service_account_trust_rules SET last_used_at=CURRENT_TIMESTAMP
            WHERE id=$1 AND account_id=$2 RETURNING id`, rule, account).Scan(&rule); err != nil {
			return err
		}
		now := time.Now()
		if !in.SubjectExpiresAt.After(now) {
			return sql.ErrNoRows
		}
		expires := now.Add(GitHubActionsLifetime).UnixMilli()
		// Round the replay deadline up so sub-millisecond precision cannot open a gap.
		replayUntil := max(expires, in.SubjectExpiresAt.Add(time.Millisecond-time.Nanosecond).UnixMilli())
		err = tx.row(ctx, `INSERT INTO github_actions_grants
            (replay_hash,token_hash,audience,organization_id,account_id,rule_id,expires_ms,replay_until_ms)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
            ON CONFLICT (replay_hash) DO NOTHING RETURNING rule_id`,
			in.ReplayHash, in.TokenHash, in.Audience, in.OrganizationID, account, rule, expires, replayUntil).Scan(&rule)
		if err != nil {
			return err
		}
		if !in.SubjectExpiresAt.After(time.Now()) {
			return sql.ErrNoRows
		}
		return nil
	})
}

func useGitHubActionsToken(ctx context.Context, s transactionStore, tokenHash, audience string) (*ServicePrincipal, error) {
	var principal ServicePrincipal
	org := &principal.Organization
	err := s.withTx(ctx, func(tx selectionTx) error {
		return tx.row(ctx, `SELECT a.id,o.id,a.role,o.name,o.type,o.created_at,COALESCE(o.updated_at,o.created_at)
            FROM github_actions_grants g
            JOIN service_account_trust_rules r ON r.id=g.rule_id AND r.account_id=g.account_id
            JOIN service_accounts a ON a.id=r.account_id AND a.organization_id=g.organization_id
            JOIN organizations o ON o.id=a.organization_id
            WHERE g.token_hash=$1 AND g.audience=$2 AND g.expires_ms>$3`,
			tokenHash, audience, time.Now().UnixMilli()).Scan(&principal.ID, &org.OrgID, &org.Role, &org.OrgName, &org.OrgType, &org.CreatedAt, &org.UpdatedAt)
	})
	if err != nil {
		return nil, err
	}
	return &principal, nil
}
