package db

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type identityTestStore interface {
	Store
	transactionStore
}

func TestIdentityStore(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		store, err := NewSqliteStore(filepath.Join(t.TempDir(), "identity.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if err := store.migrateIdentity(t.Context()); err != nil {
			t.Fatal(err)
		}
		checkIdentityStore(t, store)
	})
	t.Run("Postgres", func(t *testing.T) {
		store, _, _ := postgresSchema(t)
		if _, err := store.Migrate(t.Context()); err != nil {
			t.Fatal(err)
		}
		if result, err := store.Migrate(t.Context()); err != nil || len(result.Applied) != 0 {
			t.Fatalf("migration rerun: %+v, %v", result, err)
		}
		checkIdentityStore(t, store)
	})
}

func checkIdentityStore(t *testing.T, s identityTestStore) {
	ctx := t.Context()
	if err := s.withTx(ctx, func(tx selectionTx) error {
		for _, q := range []string{
			"INSERT INTO users (id,email,name,password_hash) VALUES (1,'a@example.test','A','x'),(2,'b@example.test','B','x')",
			"INSERT INTO organizations (id,name) VALUES (1,'Org'),(2,'Other')",
			"INSERT INTO enterprises (id,name) VALUES (1,'Company')",
			"INSERT INTO enterprise_organizations (enterprise_id,organization_id) VALUES (1,1)",
			"INSERT INTO enterprise_memberships (enterprise_id,user_id,role) VALUES (1,1,'owner')",
			"INSERT INTO organization_memberships (organization_id,user_id,role) VALUES (1,1,'admin'),(1,2,'member'),(2,1,'admin')",
		} {
			if err := tx.exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Run("Sessions", func(t *testing.T) { checkLoginSessions(t, s) })
	t.Run("PersonalKeys", func(t *testing.T) { checkPersonalKeys(t, s) })
	t.Run("ServiceKeys", func(t *testing.T) { checkServiceKeys(t, s) })
}

func checkLoginSessions(t *testing.T, s identityTestStore) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	expiry := now.Add(time.Hour)
	create := func(sid, origin, hash string, user int, expires time.Time) {
		t.Helper()
		if err := s.CreateSession(ctx, LoginSession{
			ID: sid, Origin: origin, UserID: user, ExpiresAt: expires, LastUsedAt: now.Add(-time.Hour),
			IPAddress: "127.0.0.1", UserAgent: "test",
		}, hash); err != nil {
			t.Fatal(err)
		}
	}
	create("cli", "cli", "first", 1, expiry)
	create("web", "console", "", 1, expiry)
	create("other", "console", "", 2, expiry)
	create("expired", "legacy", "expired-hash", 1, now.Add(-time.Second))
	for _, hash := range []string{"", "unknown", "expired-hash"} {
		if _, err := s.FindRefreshSession(ctx, hash); !NoRow(err) {
			t.Fatalf("invalid refresh lookup %q: %v", hash, err)
		}
	}
	for range 2 {
		session, err := s.FindRefreshSession(ctx, "first")
		if err != nil || session.ID != "cli" || session.UserID != 1 || !session.LastUsedAt.Equal(now.Add(-time.Hour)) {
			t.Fatalf("read-only refresh lookup: %+v, %v", session, err)
		}
	}
	if _, err := s.UseSession(ctx, 2, "cli"); !NoRow(err) {
		t.Fatalf("cross-owner use: %v", err)
	}
	if _, err := s.RenewSession(ctx, 2, "cli", "invalid", expiry); !NoRow(err) {
		t.Fatalf("cross-owner renewal: %v", err)
	}
	if err := s.RevokeSession(ctx, 2, "cli"); !NoRow(err) {
		t.Fatalf("cross-owner deletion: %v", err)
	}
	if _, err := s.RotateSession(ctx, "", "invalid", expiry); !NoRow(err) {
		t.Fatalf("rotation of SSO session: %v", err)
	}
	if _, err := s.UseSession(ctx, 1, "expired"); !NoRow(err) {
		t.Fatalf("expired session: %v", err)
	}
	if _, err := s.RotateSession(ctx, "expired-hash", "invalid", expiry); !NoRow(err) {
		t.Fatalf("expired refresh: %v", err)
	}
	if _, err := s.RenewSession(ctx, 1, "expired", "invalid", expiry); !NoRow(err) {
		t.Fatalf("expired renewal: %v", err)
	}

	type rotation struct {
		session *LoginSession
		err     error
	}
	done := make(chan rotation, 2)
	for _, next := range []string{"second", "third"} {
		go func() {
			session, err := s.RotateSession(ctx, "first", next, expiry.Add(time.Hour))
			done <- rotation{session, err}
		}()
	}
	a, b := <-done, <-done
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil || !NoRow(b.err) || a.session.ID != "cli" || a.session.Origin != "cli" || !a.session.ExpiresAt.Equal(expiry.Add(time.Hour)) {
		t.Fatalf("concurrent rotations: %+v, %+v", a, b)
	}
	if _, err := s.FindRefreshSession(ctx, "first"); !NoRow(err) {
		t.Fatalf("old refresh digest still matches after rotation: %v", err)
	}
	sessions, err := s.ListSessions(ctx, 1)
	if err != nil || len(sessions) != 2 || sessions[0].ID != "cli" || sessions[0].LastUsedAt.Before(now) || sessions[1].ID != "web" {
		t.Fatalf("live sessions: %+v, %v", sessions, err)
	}
	session, err := s.RenewSession(ctx, 1, "cli", "latest", expiry)
	if err != nil || session.Origin != "cli" || session.UserID != 1 || session.UserAgent != "test" || session.IPAddress != "127.0.0.1" {
		t.Fatalf("renewed: %+v, %v", session, err)
	}
	for _, stale := range []string{"first", "second", "third"} {
		if _, err := s.RotateSession(ctx, stale, "invalid", expiry); !NoRow(err) {
			t.Fatalf("stale rotation: %v", err)
		}
	}
	for range 2 {
		if err := s.RevokeRefresh(ctx, "latest"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.UseSession(ctx, 1, "cli"); !NoRow(err) {
		t.Fatalf("revoked by refresh: %v", err)
	}
	if session, err := s.UseSession(ctx, 1, "web"); err != nil || session.LastUsedAt.Before(now) {
		t.Fatalf("independent web session: %+v, %v", session, err)
	}
	if err := s.RevokeSession(ctx, 1, "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RenewSession(ctx, 1, "web", "invalid", expiry); !NoRow(err) {
		t.Fatalf("renewal after deletion: %v", err)
	}
	if list, err := s.ListSessions(ctx, 1); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("empty list: %+v, %v", list, err)
	}
	for _, kind := range []string{"refresh", "password_reset", "email_verification"} {
		digest := "legacy-" + kind
		if err := s.CreateAccountToken(ctx, 1, digest, kind, expiry); err != nil {
			t.Fatal(err)
		}
		if err := s.RevokeRefresh(ctx, digest); err != nil {
			t.Fatal(err)
		}
		_, err := s.ConsumeAccountToken(ctx, digest, kind)
		if (kind == "refresh" && !NoRow(err)) || (kind != "refresh" && err != nil) {
			t.Fatalf("legacy token %s: %v", kind, err)
		}
	}
}

func checkPersonalKeys(t *testing.T, s identityTestStore) {
	ctx := t.Context()
	key, err := s.CreatePersonalKey(ctx, 1, KeyInput{Name: "personal", TokenHash: "personal-digest"})
	if err != nil || key.ID <= 0 || key.LastUsedAt != nil || key.ExpiresAt != nil || len(key.Scopes) != 1 || key.Scopes[0] != "api" {
		t.Fatalf("personal key: %+v, %v", key, err)
	}
	if err := s.RevokePersonalKey(ctx, 2, key.ID); !NoRow(err) {
		t.Fatalf("cross-owner revoke: %v", err)
	}
	if list, err := s.ListPersonalKeys(ctx, 2); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("other user's list: %+v, %v", list, err)
	}
	principal, err := s.UseAPIKey(ctx, "personal-digest")
	if err != nil || principal.UserID != 1 || principal.Service != nil {
		t.Fatalf("personal principal: %+v, %v", principal, err)
	}
	past := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	expired, err := s.CreatePersonalKey(ctx, 1, KeyInput{Name: "expired", TokenHash: "expired-digest", ExpiresAt: &past})
	if err != nil || expired.ExpiresAt == nil || !expired.ExpiresAt.Equal(past) || expired.ExpiresAt.Location() != time.UTC {
		t.Fatalf("expiry: %+v, %v", expired, err)
	}
	if _, err := s.UseAPIKey(ctx, "expired-digest"); !NoRow(err) {
		t.Fatalf("expired key: %v", err)
	}
	keys, err := s.ListPersonalKeys(ctx, 1)
	if err != nil || len(keys) != 2 || keys[0].ID != expired.ID || keys[0].LastUsedAt != nil || keys[1].ID != key.ID || keys[1].LastUsedAt == nil {
		t.Fatalf("key list: %+v, %v", keys, err)
	}
	assertNoDigest(t, keys)
	if err := s.RevokePersonalKey(ctx, 1, key.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UseAPIKey(ctx, "personal-digest"); !NoRow(err) {
		t.Fatalf("revoked key: %v", err)
	}
}

func assertNoDigest(t *testing.T, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil || strings.Contains(string(data), "digest") || strings.Contains(string(data), "token_hash") {
		t.Fatalf("unexpected metadata: %s, %v", data, err)
	}
}

func checkServiceKeys(t *testing.T, s identityTestStore) {
	ctx := t.Context()
	exec := func(q string) {
		t.Helper()
		if err := s.withTx(ctx, func(tx selectionTx) error { return tx.exec(ctx, q) }); err != nil {
			t.Fatal(err)
		}
	}
	service := func(q ServiceQuery) DirectoryResult {
		t.Helper()
		result, err := s.ServiceAccounts(ctx, q)
		if err != nil {
			t.Fatalf("%s: %v", q.Action, err)
		}
		return result
	}
	createAccount := ServiceQuery{Actor: 1, Organization: 1, Action: "create", Name: "publish", Role: "developer"}
	id := service(createAccount).Body["id"].(int64)
	createAccount.Name = "other"
	other := service(createAccount).Body["id"].(int64)
	create := ServiceQuery{Actor: 1, Organization: 1, Account: id, Action: "create_key", Key: KeyInput{Name: "deploy", TokenHash: "service-digest"}}
	denied := create
	denied.Actor = 2
	if _, err := s.ServiceAccounts(ctx, denied); err != DirectoryError("service_account_forbidden") {
		t.Fatalf("member created a key: %v", err)
	}
	denied = create
	denied.Organization = 2
	if _, err := s.ServiceAccounts(ctx, denied); err != DirectoryError("service_account_not_found") {
		t.Fatalf("wrong organization: %v", err)
	}
	first := service(create).Body
	firstID := first["id"].(int64)
	assertNoDigest(t, first)
	if first["name"] != "deploy" || len(first) != 6 {
		t.Fatalf("service metadata: %v", first)
	}
	if err := s.RevokePersonalKey(ctx, 1, firstID); !NoRow(err) {
		t.Fatalf("service key treated as personal: %v", err)
	}
	revoke := ServiceQuery{Actor: 1, Organization: 1, Account: other, Action: "revoke_key", Target: firstID}
	if _, err := s.ServiceAccounts(ctx, revoke); err != DirectoryError("service_account_key_not_found") {
		t.Fatalf("cross-account revoke: %v", err)
	}
	principal, err := s.UseAPIKey(ctx, "service-digest")
	if err != nil || principal.UserID != 0 || principal.Service == nil || principal.Service.ID != id {
		t.Fatalf("service principal: %+v, %v", principal, err)
	}
	org := principal.Service.Organization
	if org.OrgID != 1 || org.OrgName != "Org" || org.OrgType != "team" || org.Role != "developer" || org.CreatedAt.IsZero() || !org.CreatedAt.Equal(org.UpdatedAt.Time) {
		t.Fatalf("service membership: %+v", org)
	}
	service(ServiceQuery{Actor: 1, Organization: 1, Account: id, Action: "update", Role: "viewer"})
	if err := s.RenameOrganization(ctx, 1, 1, "Renamed"); err != nil {
		t.Fatal(err)
	}
	principal, err = s.UseAPIKey(ctx, "service-digest")
	if err != nil || principal.Service.Organization.Role != "viewer" || principal.Service.Organization.OrgName != "Renamed" {
		t.Fatalf("current service membership: %+v, %v", principal, err)
	}
	if err := s.withTx(ctx, func(tx selectionTx) error {
		var account int64
		return tx.row(ctx, "SELECT id FROM service_accounts WHERE id=$1 AND last_auth_at IS NOT NULL", id).Scan(&account)
	}); err != nil {
		t.Fatalf("last authentication: %v", err)
	}

	// A uniqueness violation in the audit insert must roll back the key write.
	exec("CREATE UNIQUE INDEX fail_create ON directory_audit(operation) WHERE operation='service_account.key.create'")
	create.Key.TokenHash = "second-digest"
	if _, err := s.ServiceAccounts(ctx, create); err == nil {
		t.Fatal("service key created despite audit failure")
	}
	if _, err := s.UseAPIKey(ctx, "second-digest"); !NoRow(err) {
		t.Fatalf("create not rolled back: %v", err)
	}
	exec("DROP INDEX fail_create")
	secondID := service(create).Body["id"].(int64)
	list := ServiceQuery{Actor: 1, Organization: 1, Account: id, Action: "keys", DirectoryPage: DirectoryPage{Limit: 1}}
	page := service(list)
	assertNoDigest(t, page.Body)
	if page.Total != 2 || page.Next != 1 || page.Body["keys"].([]record)[0]["id"] != secondID {
		t.Fatalf("first page: %+v", page)
	}
	list.Offset = page.Next
	page = service(list)
	key := page.Body["keys"].([]record)[0]
	if page.Next != 0 || key["id"] != firstID || key["last_used_at"].(*time.Time) == nil {
		t.Fatalf("second page: %+v", page)
	}
	revoke.Account = id
	service(revoke)
	if _, err := s.UseAPIKey(ctx, "service-digest"); !NoRow(err) {
		t.Fatalf("service key after revoke: %v", err)
	}
	exec("CREATE UNIQUE INDEX fail_revoke ON directory_audit(operation) WHERE operation='service_account.key.revoke'")
	revoke.Target = secondID
	if _, err := s.ServiceAccounts(ctx, revoke); err == nil {
		t.Fatal("service key revoked despite audit failure")
	}
	if _, err := s.UseAPIKey(ctx, "second-digest"); err != nil {
		t.Fatalf("revoke not rolled back: %v", err)
	}
	for operation, count := range map[string]int{"service_account.key.create": 2, "service_account.key.revoke": 1} {
		audit, err := s.Enterprise(ctx, EnterpriseQuery{
			Actor: 1, ID: 1, Resource: "audit-logs", AuditFilter: AuditFilter{Operation: operation}, DirectoryPage: DirectoryPage{Limit: 10},
		})
		if err != nil {
			t.Fatal(err)
		}
		assertNoDigest(t, audit.Body)
		events := audit.Body["data"].([]record)
		if len(events) != count || events[count-1]["resources"].([]record)[0]["uid"] != strconv.FormatInt(firstID, 10) {
			t.Fatalf("filtered audit for %s: %+v", operation, events)
		}
	}

	if _, err := s.CreatePersonalKey(ctx, 1, KeyInput{Name: "private", TokenHash: "human-digest"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, LoginSession{UserID: 1, Origin: "console", ID: "human", ExpiresAt: time.Now().Add(time.Hour)}, "human-refresh"); err != nil {
		t.Fatal(err)
	}
	exec("DELETE FROM users WHERE id=1")
	if _, err := s.UseAPIKey(ctx, "human-digest"); !NoRow(err) {
		t.Fatalf("deleted user's personal key: %v", err)
	}
	if _, err := s.UseSession(ctx, 1, "human"); !NoRow(err) {
		t.Fatalf("deleted user's session: %v", err)
	}
	if _, err := s.UseAPIKey(ctx, "second-digest"); err != nil {
		t.Fatalf("creator deletion invalidated service: %v", err)
	}
	exec("UPDATE organization_memberships SET role='admin' WHERE organization_id=1 AND user_id=2")
	service(ServiceQuery{Actor: 2, Organization: 1, Account: id, Action: "delete"})
	if _, err := s.UseAPIKey(ctx, "second-digest"); !NoRow(err) {
		t.Fatalf("deleted service account: %v", err)
	}
}
