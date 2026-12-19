package db

import (
	"context"
	"database/sql"
	"time"
)

const keyColumns = "id,name,created_ms,last_used_ms,expires_ms"
const keyOrder = "created_ms DESC,id DESC"

func scanAPIKey(row scanRow) (APIKey, error) {
	var key APIKey
	var created int64
	var lastUsed, expires *int64
	if err := row.Scan(&key.ID, &key.Name, &created, &lastUsed, &expires); err != nil {
		return APIKey{}, err
	}
	key.CreatedAt = time.UnixMilli(created).UTC()
	if lastUsed != nil {
		used := time.UnixMilli(*lastUsed).UTC()
		key.LastUsedAt = &used
	}
	if expires != nil {
		expiry := time.UnixMilli(*expires).UTC()
		key.ExpiresAt = &expiry
	}
	key.Scopes = []string{"api"}
	return key, nil
}

func (key APIKey) metadata() record {
	return record{
		"id": key.ID, "name": key.Name, "created_at": key.CreatedAt,
		"last_used_at": key.LastUsedAt, "expires_at": key.ExpiresAt, "scopes": key.Scopes,
	}
}

func insertAPIKey(ctx context.Context, tx selectionTx, userID *int, accountID *int64, input KeyInput) (APIKey, error) {
	var expires any
	if input.ExpiresAt != nil {
		expires = input.ExpiresAt.UnixMilli()
	}
	return scanAPIKey(tx.row(ctx, `INSERT INTO api_keys(user_id,account_id,token_hash,name,created_ms,expires_ms)
        VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+keyColumns,
		userID, accountID, input.TokenHash, input.Name, time.Now().UnixMilli(), expires))
}

func createPersonalKey(ctx context.Context, s transactionStore, userID int, input KeyInput) (APIKey, error) {
	var key APIKey
	err := s.withTx(ctx, func(tx selectionTx) error {
		var err error
		key, err = insertAPIKey(ctx, tx, &userID, nil, input)
		return err
	})
	return key, err
}

func listPersonalKeys(ctx context.Context, s transactionStore, userID int) ([]APIKey, error) {
	keys := []APIKey{}
	err := s.withTx(ctx, func(tx selectionTx) error {
		rows, err := tx.rows(ctx, "SELECT "+keyColumns+" FROM api_keys WHERE user_id=$1 ORDER BY "+keyOrder, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			key, err := scanAPIKey(rows)
			if err != nil {
				return err
			}
			keys = append(keys, key)
		}
		return rows.Err()
	})
	return keys, err
}

func revokePersonalKey(ctx context.Context, s transactionStore, userID int, id int64) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		return tx.row(ctx, "DELETE FROM api_keys WHERE user_id=$1 AND id=$2 RETURNING id", userID, id).Scan(&id)
	})
}

func useAPIKey(ctx context.Context, s transactionStore, tokenHash string) (*KeyPrincipal, error) {
	var principal KeyPrincipal
	err := s.withTx(ctx, func(tx selectionTx) error {
		var userID *int
		var accountID *int64
		err := tx.row(ctx, `UPDATE api_keys SET last_used_ms=$1
            WHERE token_hash=$2 AND (expires_ms IS NULL OR expires_ms>$1)
            RETURNING user_id,account_id`, time.Now().UnixMilli(), tokenHash).Scan(&userID, &accountID)
		if err != nil {
			return err
		}
		if userID != nil && *userID > 0 && accountID == nil {
			principal.UserID = *userID
			return nil
		}
		if accountID == nil || userID != nil {
			return sql.ErrNoRows
		}

		principal.Service = &ServicePrincipal{ID: *accountID}
		org := &principal.Service.Organization
		err = tx.row(ctx, `UPDATE service_accounts SET last_auth_at=CURRENT_TIMESTAMP
            WHERE id=$1 RETURNING organization_id,role`, *accountID).Scan(&org.OrgID, &org.Role)
		if err != nil {
			return err
		}
		return tx.row(ctx, `SELECT name,type,created_at,COALESCE(updated_at,created_at)
            FROM organizations WHERE id=$1`, org.OrgID).Scan(&org.OrgName, &org.OrgType, &org.CreatedAt, &org.UpdatedAt)
	})
	if err != nil {
		return nil, err
	}
	return &principal, nil
}
