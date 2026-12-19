package db

import (
	"context"
	"strings"
	"unicode/utf8"
)

type GithubRule struct {
	Owner       string  `json:"repository_owner"`
	OwnerID     int64   `json:"repository_owner_id"`
	Repository  string  `json:"repository_name"`
	Workflow    string  `json:"workflow_path"`
	Environment *string `json:"environment"`
	Ref         *string `json:"ref_pattern"`
}

type ServiceQuery struct {
	Actor, Organization int
	Account, Target     int64
	Action, Name, Role  string
	Rule                GithubRule
	Key                 KeyInput
	DirectoryPage
}

func (s *SqliteStore) ServiceAccounts(ctx context.Context, q ServiceQuery) (DirectoryResult, error) {
	return serviceAccounts(ctx, s, q)
}
func (s *PgStore) ServiceAccounts(ctx context.Context, q ServiceQuery) (DirectoryResult, error) {
	return serviceAccounts(ctx, s, q)
}

const serviceColumns = `s.id,s.organization_id,s.name,s.role,s.created_at,s.created_by_user_id,u.email,s.last_auth_at`
const serviceFrom = `FROM service_accounts s LEFT JOIN users u ON u.id=s.created_by_user_id `

func scanService(row scanRow) (record, error) {
	var id int64
	var org int
	var name, role string
	var created ShorebirdTime
	var creator *int
	var email *string
	var last NullShorebirdTime
	err := row.Scan(&id, &org, &name, &role, &created, &creator, &email, &last)
	return record{"id": id, "organization_id": org, "name": name, "role": role, "label": name + "[bot]", "created_by_user_id": creator,
		"created_by_email": email, "created_at": created.Time, "last_auth_at": last.Ptr()}, err
}

func (d *directoryReader) enterpriseAccounts(q EnterpriseQuery) error {
	order, err := directoryOrder(q.Sort, "lower(o.name),o.id,lower(s.name),s.id", map[string]string{
		"account": "lower(s.name)", "organization": "lower(o.name)", "created_by": "lower(u.email)", "last_used": "s.last_auth_at",
	})
	if err != nil {
		return err
	}
	selected := map[int]bool{}
	err = d.list("service_accounts", serviceColumns, serviceFrom+`JOIN enterprise_organizations e ON e.organization_id=s.organization_id
        JOIN organizations o ON o.id=s.organization_id WHERE e.enterprise_id=$1`, order, []any{q.ID}, func(row scanRow) (record, error) {
		v, err := scanService(row)
		if err != nil {
			return nil, err
		}
		selected[v["organization_id"].(int)] = true
		v["user_id"] = v["id"]
		for _, key := range []string{"id", "organization_id", "label", "created_by_user_id"} {
			delete(v, key)
		}
		return v, nil
	})
	if err != nil {
		return err
	}
	return d.teams(q.ID, selected)
}

const trustColumns = `id,created_at,created_by_user_id,last_used_at,repository_owner,repository_owner_id,repository_name,workflow_path,environment,ref_pattern`

func scanTrust(row scanRow) (record, error) {
	var id int64
	var created ShorebirdTime
	var creator *int
	var used NullShorebirdTime
	var g GithubRule
	err := row.Scan(&id, &created, &creator, &used, &g.Owner, &g.OwnerID, &g.Repository, &g.Workflow, &g.Environment, &g.Ref)
	return record{"id": id, "provider": "github", "created_at": created.Time, "created_by_user_id": creator, "last_used_at": used.Ptr(), "github": g}, err
}

func serviceAccounts(ctx context.Context, s transactionStore, q ServiceQuery) (DirectoryResult, error) {
	d := directoryReader{ctx: ctx, page: q.DirectoryPage, result: DirectoryResult{Body: record{}}}
	err := s.withTx(ctx, func(tx selectionTx) error {
		d.tx = tx
		switch q.Action {
		case "list", "check", "rules", "keys":
		default:
			// Lock the caller's actual membership through the write, even after an external lookup.
			if err := tx.exec(ctx, `UPDATE organization_memberships SET id=id WHERE organization_id=$1 AND user_id=$2`, q.Organization, q.Actor); err != nil {
				return err
			}
		}
		var role string
		err := tx.row(ctx, `SELECT role FROM organization_memberships WHERE organization_id=$1 AND user_id=$2`, q.Organization, q.Actor).Scan(&role)
		if NoRow(err) {
			return DirectoryError("organization_membership_guard_error")
		}
		if err != nil {
			return err
		}
		if role != "owner" && role != "admin" {
			return DirectoryError("service_account_forbidden")
		}
		if q.Action == "list" {
			return d.list("service_accounts", serviceColumns, serviceFrom+"WHERE s.organization_id=$1", "s.id", []any{q.Organization}, scanService)
		}
		if q.Action != "create" {
			var id int64
			err := tx.row(ctx, "SELECT id FROM service_accounts WHERE id=$1 AND organization_id=$2", q.Account, q.Organization).Scan(&id)
			if NoRow(err) {
				return DirectoryError("service_account_not_found")
			}
			if err != nil {
				return err
			}
		}
		audit := func(operation string, activity int, resource string, id int64, role string) error {
			return logDirectoryChange(ctx, tx, 0, q.Organization, q.Actor, operation, activity, resource, id, role)
		}
		switch q.Action {
		case "check":
			return nil
		case "create", "update":
			switch q.Role {
			case "viewer", "developer", "appManager", "auditor":
			default:
				return DirectoryError("service_account_bad_request")
			}
			activity := 3
			if q.Action == "create" {
				q.Name = strings.TrimSpace(q.Name)
				if q.Name == "" || utf8.RuneCountInString(q.Name) > 64 || strings.ContainsRune(q.Name, 0) {
					return DirectoryError("service_account_bad_request")
				}
				activity = 1
				err = tx.row(ctx, `INSERT INTO service_accounts(organization_id,name,role,created_by_user_id) VALUES($1,$2,$3,$4) RETURNING id`, q.Organization, q.Name, q.Role, q.Actor).Scan(&q.Account)
			} else {
				err = tx.exec(ctx, "UPDATE service_accounts SET role=$1 WHERE id=$2 AND organization_id=$3", q.Role, q.Account, q.Organization)
			}
			if err != nil {
				return err
			}
			d.result.Body, err = scanService(tx.row(ctx, "SELECT "+serviceColumns+" "+serviceFrom+"WHERE s.id=$1 AND s.organization_id=$2", q.Account, q.Organization))
			if err != nil {
				return err
			}
			return audit("service_account."+q.Action, activity, "service_account", q.Account, q.Role)
		case "delete":
			err := tx.row(ctx, "DELETE FROM service_accounts WHERE id=$1 AND organization_id=$2 RETURNING id", q.Account, q.Organization).Scan(&q.Account)
			if NoRow(err) {
				return DirectoryError("service_account_not_found")
			}
			if err != nil {
				return err
			}
			return audit("service_account.delete", 4, "service_account", q.Account, "")
		case "rules":
			return d.list("trust_rules", trustColumns, "FROM service_account_trust_rules WHERE account_id=$1", "id", []any{q.Account}, scanTrust)
		case "create_rule":
			g := q.Rule
			if g.OwnerID <= 0 {
				return DirectoryError("service_account_bad_request")
			}
			d.result.Body, err = scanTrust(tx.row(ctx, `INSERT INTO service_account_trust_rules
                (account_id,created_by_user_id,repository_owner,repository_owner_id,repository_name,workflow_path,environment,ref_pattern)
                VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING RETURNING `+trustColumns,
				q.Account, q.Actor, g.Owner, g.OwnerID, g.Repository, g.Workflow, g.Environment, g.Ref))
			if NoRow(err) {
				return DirectoryError("service_account_trust_rule_exists")
			}
			if err != nil {
				return err
			}
			return audit("service_account.trust_rule.create", 1, "trust_rule", d.result.Body["id"].(int64), "")
		case "delete_rule":
			err := tx.row(ctx, "DELETE FROM service_account_trust_rules WHERE account_id=$1 AND id=$2 RETURNING id", q.Account, q.Target).Scan(&q.Target)
			if NoRow(err) {
				return DirectoryError("service_account_trust_rule_not_found")
			}
			if err != nil {
				return err
			}
			return audit("service_account.trust_rule.delete", 4, "trust_rule", q.Target, "")
		case "keys":
			return d.list("keys", keyColumns, "FROM api_keys WHERE account_id=$1", keyOrder, []any{q.Account}, func(row scanRow) (record, error) {
				key, err := scanAPIKey(row)
				return key.metadata(), err
			})
		case "create_key":
			key, err := insertAPIKey(ctx, tx, nil, &q.Account, q.Key)
			if err != nil {
				return err
			}
			d.result.Body = key.metadata()
			return audit("service_account.key.create", 1, "api_key", key.ID, "")
		case "revoke_key":
			err := tx.row(ctx, "DELETE FROM api_keys WHERE account_id=$1 AND id=$2 RETURNING id", q.Account, q.Target).Scan(&q.Target)
			if NoRow(err) {
				return DirectoryError("service_account_key_not_found")
			}
			if err != nil {
				return err
			}
			return audit("service_account.key.revoke", 4, "api_key", q.Target, "")
		default:
			return DirectoryError("service_account_bad_request")
		}
	})
	return d.result, err
}
