package db

import (
	"context"
	"fmt"
	"strconv"
	"time"
)

// Snapshot the enterprise at write time. Moving an organization must not
// expose its earlier activity to another enterprise.
func logDirectoryChange(ctx context.Context, tx selectionTx, enterprise, org, actor int, operation string, activity int, resource string, target int64, role string) error {
	return tx.exec(ctx, `INSERT INTO directory_audit (enterprise_id,organization_id,actor_id,operation,activity,resource,target_id,role,occurred_ms)
        VALUES(coalesce(nullif($1,0),(SELECT enterprise_id FROM enterprise_organizations WHERE organization_id=$2)),
               nullif($2,0),$3,$4,$5,$6,$7,nullif($8,''),$9)`, enterprise, org, actor, operation, activity, resource, target, role, time.Now().UnixMilli())
}

type AuditFilter struct {
	Asc              bool
	Start, End       *time.Time
	ActorID          int
	AppID, Operation string
}

func (d *directoryReader) audit(q EnterpriseQuery) error {
	query := `SELECT id,organization_id,actor_id,operation,activity,resource,target_id,role,occurred_ms
        FROM directory_audit WHERE enterprise_id=$1`
	args := []any{q.ID}
	where := func(condition string, value any) {
		args = append(args, value)
		query += fmt.Sprintf(" AND %s $%d", condition, len(args))
	}
	switch q.Operation {
	case "":
	case "organization.member.add", "organization.member.update", "organization.member.remove", "enterprise.member.role",
		"service_account.create", "service_account.update", "service_account.delete", "service_account.trust_rule.create", "service_account.trust_rule.delete",
		"service_account.key.create", "service_account.key.revoke":
		where("operation =", q.Operation)
	default:
		return DirectoryError("invalid_operation")
	}
	if q.ActorID != 0 {
		where("actor_id =", q.ActorID)
	}
	if q.Start != nil {
		where("occurred_ms >=", q.Start.UnixMilli())
	}
	if q.End != nil {
		where("occurred_ms <=", q.End.UnixMilli())
	}
	if q.AppID != "" {
		query += " AND FALSE"
	} // Directory changes never target an app.
	if q.Asc {
		where("occurred_ms <=", time.Now().Add(-time.Minute).UnixMilli())
		where("id >", q.Offset)
		query += " ORDER BY id ASC"
	} else {
		if q.Offset != 0 {
			where("id <", q.Offset)
		}
		query += " ORDER BY id DESC"
	}
	query += fmt.Sprintf(" LIMIT %d", q.Limit+1)
	entries := []record{}
	last := q.Offset
	err := d.each(query, args, func(row scanRow) error {
		var id, activity int
		var org, actor *int
		var target, occurred int64
		var operation, resource string
		var role *string
		if err := row.Scan(&id, &org, &actor, &operation, &activity, &resource, &target, &role, &occurred); err != nil {
			return err
		}
		if len(entries) == q.Limit {
			d.result.Next = last
			return nil
		}
		last = id
		meta := record{"uid": strconv.Itoa(id), "version": "1.9.0", "log_name": "audit", "product": record{"name": "Shorebird", "vendor_name": "Shorebird"}}
		if org != nil {
			meta["tenant_uid"] = strconv.Itoa(*org)
		}
		user := record{"type_id": 1, "type": "User"}
		if actor != nil {
			user["uid"] = strconv.Itoa(*actor)
		}
		unmapped := record{"enterprise_id": q.ID}
		if role != nil {
			unmapped["role"] = *role
		}
		entries = append(entries, record{
			"class_uid": 6003, "category_uid": 6, "activity_id": activity, "type_uid": 600300 + activity,
			"time": occurred, "severity_id": 1, "status_id": 1, "metadata": meta, "api": record{"operation": operation},
			"actor": record{"user": user}, "src_endpoint": record{"name": "unknown"},
			"resources": []record{{"type": resource, "uid": strconv.FormatInt(target, 10)}}, "unmapped": unmapped,
		})
		return nil
	})
	if err != nil {
		return err
	}
	if q.Asc {
		d.result.Next = last
	}
	d.result.Body["data"] = entries
	return nil
}
