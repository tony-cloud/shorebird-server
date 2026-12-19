package db

import (
	"path/filepath"
	"testing"
)

func TestDirectoryStore(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		store, err := NewSqliteStore(filepath.Join(t.TempDir(), "directory.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if err := store.migrateDirectory(t.Context()); err != nil {
			t.Fatal(err)
		}
		checkDirectoryStore(t, store)
	})
	t.Run("Postgres", func(t *testing.T) {
		store, _, _ := postgresSchema(t)
		if _, err := store.Migrate(t.Context()); err != nil {
			t.Fatal(err)
		}
		checkDirectoryStore(t, store)
	})
}

func checkDirectoryStore(t *testing.T, s interface {
	Store
	transactionStore
}) {
	ctx := t.Context()
	if err := s.withTx(ctx, func(tx selectionTx) error {
		for _, query := range []string{
			"INSERT INTO users (id,email,name,password_hash) VALUES (1,'a@example.test','A','x'),(2,'b@example.test','B','x')",
			"INSERT INTO organizations (id,name) VALUES (1,'Org')",
			"INSERT INTO enterprises (id,name) VALUES (1,'Company')",
			"INSERT INTO enterprise_organizations (enterprise_id,organization_id) VALUES (1,1)",
			"INSERT INTO enterprise_memberships (enterprise_id,user_id,role) VALUES (1,1,'owner'),(1,2,'owner')",
			"INSERT INTO organization_memberships (organization_id,user_id,role) VALUES (1,1,'admin')",
		} {
			if err := tx.exec(ctx, query); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for user := 1; user <= 2; user++ {
		go func(actor int) { done <- s.SetEnterpriseRole(ctx, actor, 1, actor, "member") }(user)
	}
	a, b := <-done, <-done
	if a != nil {
		a, b = b, a
	}
	if a != nil || b != DirectoryError("enterprise_last_owner") {
		t.Fatalf("concurrent demotions: %v, %v", a, b)
	}
	account, err := s.ServiceAccounts(ctx, ServiceQuery{Actor: 1, Organization: 1, Action: "create", Name: "deploy", Role: "developer"})
	if err != nil {
		t.Fatal(err)
	}
	accountID := account.Body["id"].(int64)
	if accountID <= 2147483647 {
		t.Fatalf("service account id %d in human id range", accountID)
	}
	owner := 1
	if err := s.withTx(ctx, func(tx selectionTx) error {
		return tx.row(ctx, "SELECT user_id FROM enterprise_memberships WHERE role='owner'").Scan(&owner)
	}); err != nil {
		t.Fatal(err)
	}
	query := EnterpriseQuery{Actor: owner, ID: 1, DirectoryPage: DirectoryPage{Limit: 30}}
	for _, resource := range []string{"enterprises", "organizations", "members", "guests", "service-accounts", "apps", "audit-logs"} {
		query.Resource = resource
		result, err := s.Enterprise(ctx, query)
		if err != nil {
			t.Fatalf("%s: %v", resource, err)
		}
		if resource == "audit-logs" && len(result.Body["data"].([]record)) != 3 {
			t.Fatalf("audit: %v", result.Body)
		}
	}
	err = s.withTx(ctx, func(tx selectionTx) error {
		return tx.exec(ctx, "DELETE FROM enterprise_organizations WHERE enterprise_id=1")
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.Enterprise(ctx, query)
	if err != nil || len(result.Body["data"].([]record)) != 3 {
		t.Fatalf("audit history after detach: %v, %v", result.Body, err)
	}
}
