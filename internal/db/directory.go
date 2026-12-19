package db

import (
	"context"
	_ "embed"
	"fmt"
	"strings"
)

//go:embed directory_sqlite.sql
var directorySQLite string

func (s *SqliteStore) migrateDirectory(ctx context.Context) error {
	return s.withTx(ctx, func(tx selectionTx) error { return tx.exec(ctx, directorySQLite) })
}

type DirectoryStore interface {
	Enterprise(context.Context, EnterpriseQuery) (DirectoryResult, error)
	SetEnterpriseRole(ctx context.Context, actor, enterprise, user int, role string) error
	ServiceAccounts(context.Context, ServiceQuery) (DirectoryResult, error)
}

type DirectoryError string

func (e DirectoryError) Error() string { return string(e) }

type DirectoryPage struct{ Offset, Limit int }
type EnterpriseQuery struct {
	Actor, ID, Organization int
	Resource, Sort          string
	Removed                 bool
	DirectoryPage
	AuditFilter
}

type record = map[string]any
type DirectoryResult struct {
	Body        map[string]any
	Total, Next int
}

type directoryReader struct {
	ctx    context.Context
	tx     selectionTx
	page   DirectoryPage
	result DirectoryResult
}

func (d *directoryReader) each(query string, args []any, scan func(scanRow) error) error {
	rows, err := d.tx.rows(d.ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Every list uses a stable tie breaker and binds filter values separately.
func (d *directoryReader) list(key, columns, from, order string, args []any, item func(scanRow) (record, error)) error {
	q := "SELECT " + columns + " " + from + " ORDER BY " + order
	if d.page.Limit > 0 {
		err := d.tx.row(d.ctx, "SELECT count(*) "+from, args...).Scan(&d.result.Total)
		if err != nil {
			return err
		}
		q += fmt.Sprintf(" LIMIT %d OFFSET %d", d.page.Limit, d.page.Offset)
	}
	values := []record{}
	err := d.each(q, args, func(row scanRow) error {
		v, err := item(row)
		if err == nil {
			values = append(values, v)
		}
		return err
	})
	if err != nil {
		return err
	}
	d.result.Body[key] = values
	if d.page.Limit > 0 {
		d.result.Body["total_count"] = d.result.Total
		if len(values) > 0 && d.page.Offset+len(values) < d.result.Total {
			d.result.Next = d.page.Offset + len(values)
		}
	}
	return nil
}

func (s *SqliteStore) Enterprise(ctx context.Context, q EnterpriseQuery) (DirectoryResult, error) {
	return enterprise(ctx, s, q)
}
func (s *PgStore) Enterprise(ctx context.Context, q EnterpriseQuery) (DirectoryResult, error) {
	return enterprise(ctx, s, q)
}
func enterprise(ctx context.Context, s transactionStore, q EnterpriseQuery) (DirectoryResult, error) {
	d := directoryReader{ctx: ctx, page: q.DirectoryPage, result: DirectoryResult{Body: record{}}}
	err := s.withTx(ctx, func(tx selectionTx) error {
		d.tx = tx
		if q.Resource == "enterprises" {
			return d.list("enterprises", "e.id,e.name,m.role",
				`FROM enterprises e JOIN enterprise_memberships m ON m.enterprise_id=e.id WHERE m.user_id=$1 AND m.removed_at IS NULL`, "lower(e.name),e.id", []any{q.Actor}, func(row scanRow) (record, error) {
					var id int
					var name, role string
					err := row.Scan(&id, &name, &role)
					return record{"id": id, "name": name, "role": role}, err
				})
		}
		name, role, err := enterpriseRole(ctx, tx, q.ID, q.Actor)
		if err != nil {
			return err
		}
		if q.Resource == "billing" || q.Resource == "billing/organizations" {
			if role != "owner" && role != "billingManager" {
				return DirectoryError("enterprise_billing_required")
			}
			if q.Resource == "billing" {
				d.result.Body = record{"has_billing_account": false, "plan": nil, "position": nil}
			} else {
				d.result.Body = record{"organizations": []record{}, "total_count": 0}
			}
			return nil
		}
		if role != "owner" && role != "admin" {
			return DirectoryError("enterprise_admin_required")
		}
		switch q.Resource {
		case "":
			domains := []string{}
			err := d.each("SELECT domain FROM enterprise_domains WHERE enterprise_id=$1 ORDER BY domain", []any{q.ID}, func(row scanRow) error {
				var domain string
				if err := row.Scan(&domain); err != nil {
					return err
				}
				domains = append(domains, domain)
				return nil
			})
			d.result.Body = record{"id": q.ID, "name": name, "domains": domains}
			return err
		case "organizations":
			return d.teams(q.ID, nil)
		case "organization_members":
			var exists bool
			if err := tx.row(ctx, "SELECT EXISTS(SELECT 1 FROM enterprise_organizations WHERE enterprise_id=$1 AND organization_id=$2)", q.ID, q.Organization).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return DirectoryError("enterprise_organization_not_found")
			}
			return d.list("users", "u.id,u.email,u.name,m.role", `FROM organization_memberships m JOIN users u ON m.user_id=u.id
                JOIN enterprise_organizations e ON e.organization_id=m.organization_id WHERE e.enterprise_id=$1 AND m.organization_id=$2`,
				"m.created_at,m.id", []any{q.ID, q.Organization}, func(row scanRow) (record, error) {
					var id int
					var email, name, role string
					err := row.Scan(&id, &email, &name, &role)
					return record{"user": record{"id": id, "email": email, "display_name": name}, "role": directoryOrgRole(role)}, err
				})
		case "apps":
			return d.list("apps", "o.id,o.name,CAST(a.id AS TEXT),a.display_name", `FROM enterprise_organizations e JOIN organizations o ON o.id=e.organization_id
                JOIN apps a ON a.organization_id=o.id WHERE e.enterprise_id=$1`,
				"lower(o.name),o.id,lower(a.display_name),a.id", []any{q.ID}, func(row scanRow) (record, error) {
					var org int
					var name, app, display string
					err := row.Scan(&org, &name, &app, &display)
					return record{"organization_id": org, "organization_name": name, "app_id": app, "app_display_name": display}, err
				})
		case "members", "guests":
			return d.people(q)
		case "service-accounts":
			return d.enterpriseAccounts(q)
		case "audit-logs":
			return d.audit(q)
		default:
			return DirectoryError("enterprise_not_found")
		}
	})
	return d.result, err
}

func enterpriseRole(ctx context.Context, tx selectionTx, id, actor int) (string, string, error) {
	var name, role string
	err := tx.row(ctx, `SELECT e.name,m.role FROM enterprises e JOIN enterprise_memberships m ON m.enterprise_id=e.id
        WHERE e.id=$1 AND m.user_id=$2 AND m.removed_at IS NULL`, id, actor).Scan(&name, &role)
	if NoRow(err) {
		err = DirectoryError("enterprise_not_found")
	}
	return name, role, err
}

func directoryOrgRole(role string) string {
	switch role {
	case "owner", "admin", "appManager", "developer", "auditor":
		return role
	}
	return "viewer"
}

func (d *directoryReader) teams(id int, selected map[int]bool) error {
	from := `FROM enterprise_organizations e JOIN organizations o ON o.id=e.organization_id WHERE e.enterprise_id=$1`
	columns := `o.id,o.name,e.default_role,
        (SELECT count(*) FROM organization_memberships m WHERE m.organization_id=o.id),
        (SELECT count(*) FROM apps a WHERE a.organization_id=o.id)`
	key := "organizations"
	if selected != nil {
		key = "teams"
		d.result.Body["apps"] = []record{}
		if len(selected) == 0 {
			d.result.Body[key] = []record{}
			return nil
		}
		ids := make([]string, 0, len(selected))
		for id := range selected {
			ids = append(ids, fmt.Sprint(id))
		}
		from += " AND o.id IN (" + strings.Join(ids, ",") + ")"
		d.page = DirectoryPage{}
	}
	teams := map[int]record{}
	err := d.list(key, columns, from, "lower(o.name),o.id", []any{id}, func(row scanRow) (record, error) {
		var org, count, apps int
		var name string
		var role *string
		if err := row.Scan(&org, &name, &role, &count, &apps); err != nil {
			return nil, err
		}
		team := record{"id": org, "name": name, "member_count": count, "app_count": apps, "default_role": role, "apps": []record{}}
		teams[org] = team
		return team, nil
	})
	if err != nil || len(teams) == 0 {
		return err
	}
	ids := make([]string, 0, len(teams))
	for org := range teams {
		ids = append(ids, fmt.Sprint(org))
	}
	return d.each(`SELECT organization_id,CAST(id AS TEXT),display_name FROM
        (SELECT a.*,row_number() OVER (PARTITION BY a.organization_id ORDER BY lower(a.display_name),a.id) AS position
        FROM apps a JOIN enterprise_organizations e ON e.organization_id=a.organization_id
        WHERE e.enterprise_id=$1 AND a.organization_id IN (`+strings.Join(ids, ",")+`)) ranked
        WHERE position<=5 ORDER BY organization_id,position`, []any{id}, func(row scanRow) error {
		var org int
		var app, name string
		if err := row.Scan(&org, &app, &name); err != nil {
			return err
		}
		team := teams[org]
		team["apps"] = append(team["apps"].([]record), record{"id": app, "display_name": name})
		return nil
	})
}

func directoryOrder(sort, fallback string, fields map[string]string) (string, error) {
	if sort == "" {
		return fallback, nil
	}
	column, ok := fields[strings.TrimPrefix(sort, "-")]
	if !ok {
		return "", DirectoryError("enterprise_sort_invalid")
	}
	if column == "" {
		return fallback, nil
	}
	if strings.HasPrefix(sort, "-") {
		column += " DESC"
	}
	return column + " NULLS LAST," + fallback, nil
}

func (d *directoryReader) people(q EnterpriseQuery) error {
	guest := q.Resource == "guests"
	fallback := "lower(u.email),u.id"
	fields := map[string]string{"person": "lower(u.name)", "last_sign_in": "", "last_active": ""}
	from := `FROM users u LEFT JOIN enterprise_memberships e ON e.user_id=u.id AND e.enterprise_id=$1
        WHERE e.user_id IS NULL AND EXISTS(SELECT 1 FROM organization_memberships m JOIN enterprise_organizations o
        ON o.organization_id=m.organization_id WHERE m.user_id=u.id AND o.enterprise_id=$1)`
	if guest {
		d.result.Body["outside_guest_policy_count"] = 0
	} else {
		from = `FROM users u JOIN enterprise_memberships e ON e.user_id=u.id WHERE e.enterprise_id=$1 AND e.removed_at IS `
		if q.Removed {
			from += "NOT "
		}
		from += "NULL"
		fallback = "CASE e.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END," + fallback
		fields["account"] = ""
		fields["role"] = "e.role"
		fields["removed"] = "e.removed_at"
		fields["removed_by"] = "e.removed_by_email"
		var active, removed int
		if err := d.tx.row(d.ctx, `SELECT count(*)-count(removed_at),count(removed_at) FROM enterprise_memberships WHERE enterprise_id=$1`, q.ID).Scan(&active, &removed); err != nil {
			return err
		}
		d.result.Body["member_count"] = active
		d.result.Body["removed_count"] = removed
	}
	order, err := directoryOrder(q.Sort, fallback, fields)
	if err != nil {
		return err
	}
	people := map[int]record{}
	ids := []string{}
	err = d.list(q.Resource, "u.id,u.email,u.name,e.role,e.removed_at,e.removed_by_email", from, order, []any{q.ID}, func(row scanRow) (record, error) {
		var id int
		var email, name string
		var role, by *string
		var removed NullShorebirdTime
		if err := row.Scan(&id, &email, &name, &role, &removed, &by); err != nil {
			return nil, err
		}
		person := record{"user_id": id, "email": email, "display_name": name, "kind": "user", "teams": []record{}, "app_grants": []record{}, "sign_in_method": nil, "signed_in_at": nil, "last_active_at": nil}
		if guest {
			person["outside_guest_policy"] = false
		} else {
			person["role"] = role
			person["removed_at"] = removed.Ptr()
			person["removed_by_email"] = by
		}
		people[id] = person
		ids = append(ids, fmt.Sprint(id))
		return person, nil
	})
	if err != nil {
		return err
	}
	selected := map[int]bool{}
	if len(ids) > 0 {
		err = d.each(`SELECT m.user_id,m.organization_id,m.role FROM organization_memberships m
            JOIN enterprise_organizations o ON o.organization_id=m.organization_id
            WHERE o.enterprise_id=$1 AND m.user_id IN (`+strings.Join(ids, ",")+`) ORDER BY m.organization_id`, []any{q.ID}, func(row scanRow) error {
			var user, org int
			var role string
			if err := row.Scan(&user, &org, &role); err != nil {
				return err
			}
			person := people[user]
			person["teams"] = append(person["teams"].([]record), record{"team_id": org, "role": directoryOrgRole(role)})
			selected[org] = true
			return nil
		})
		if err != nil {
			return err
		}
	}
	return d.teams(q.ID, selected)
}

func (s *SqliteStore) SetEnterpriseRole(ctx context.Context, a, e, u int, role string) error {
	return setEnterpriseRole(ctx, s, a, e, u, role)
}
func (s *PgStore) SetEnterpriseRole(ctx context.Context, a, e, u int, role string) error {
	return setEnterpriseRole(ctx, s, a, e, u, role)
}
func setEnterpriseRole(ctx context.Context, s transactionStore, actor, enterprise, user int, role string) error {
	return s.withTx(ctx, func(tx selectionTx) error {
		// Serialize changes before checking the actor and counting remaining owners.
		if err := tx.exec(ctx, "UPDATE enterprises SET id=id WHERE id=$1", enterprise); err != nil {
			return err
		}
		_, caller, err := enterpriseRole(ctx, tx, enterprise, actor)
		if err != nil {
			return err
		}
		if caller != "owner" {
			return DirectoryError("enterprise_owner_required")
		}
		switch role {
		case "owner", "admin", "member", "billingManager":
		default:
			return DirectoryError("enterprise_role_invalid")
		}
		_, current, err := enterpriseRole(ctx, tx, enterprise, user)
		if err == DirectoryError("enterprise_not_found") {
			return DirectoryError("enterprise_member_not_found")
		}
		if err != nil {
			return err
		}
		if current == "owner" && role != "owner" {
			var owners int
			if err := tx.row(ctx, "SELECT count(*) FROM enterprise_memberships WHERE enterprise_id=$1 AND role='owner' AND removed_at IS NULL", enterprise).Scan(&owners); err != nil {
				return err
			}
			if owners <= 1 {
				return DirectoryError("enterprise_last_owner")
			}
		}
		if err := tx.exec(ctx, "UPDATE enterprise_memberships SET role=$1 WHERE enterprise_id=$2 AND user_id=$3", role, enterprise, user); err != nil {
			return err
		}
		return logDirectoryChange(ctx, tx, enterprise, 0, actor, "enterprise.member.role", 3, "user", int64(user), role)
	})
}
