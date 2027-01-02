package db

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAccountSecurity(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		store, err := NewSqliteStore(filepath.Join(t.TempDir(), "security.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		checkAccountSecurity(t, store, func() error { return store.migrate(t.Context()) })
	})
	t.Run("Postgres", func(t *testing.T) {
		store, _, _ := postgresSchema(t)
		migrate := func() error {
			_, err := store.Migrate(t.Context())
			return err
		}
		if err := migrate(); err != nil {
			t.Fatal(err)
		}
		checkAccountSecurity(t, store, migrate)
	})
}

func checkRegistrationSettings(t *testing.T, s Store, want string) {
	t.Helper()
	for _, key := range []string{"registration_enabled", "sso_registration_enabled"} {
		if got, err := s.GetSetting(t.Context(), key); err != nil || got != want {
			t.Fatalf("%s = %q, %v, want %q", key, got, err, want)
		}
	}
}

func checkAccountSecurity(t *testing.T, s identityTestStore, migrate func() error) {
	ctx := t.Context()
	checkRegistrationSettings(t, s, "false")
	for _, key := range []string{"registration_enabled", "sso_registration_enabled"} {
		if err := s.SetSetting(ctx, key, "true"); err != nil {
			t.Fatal(err)
		}
	}
	if created, err := s.EnsureDefaultAdmin(ctx, "Admin@example.test", "Admin", "existing"); err != nil || !created {
		t.Fatalf("create default administrator: %t, %v", created, err)
	}
	if err := migrate(); err != nil {
		t.Fatal(err)
	}
	checkRegistrationSettings(t, s, "true")
	admin, err := s.GetUserByEmail(ctx, "Admin@example.test")
	if err != nil || !admin.IsAdmin || !admin.EmailVerified || admin.PasswordHash != "existing" {
		t.Fatalf("administrator after restart: %+v, %v", admin, err)
	}
	id, err := s.CreateUser(ctx, "user@example.test", "User", "password")
	if err != nil {
		t.Fatal(err)
	}
	if u, err := s.GetUserByID(ctx, id); err != nil || u.EmailVerified {
		t.Fatalf("new registration: %+v, %v", u, err)
	}
	t.Run("EmailLookup", func(t *testing.T) { checkAccountEmails(t, s, admin.ID) })
	t.Run("Invitations", func(t *testing.T) { checkInvitations(t, s, admin.ID, id) })
	t.Run("MFA", func(t *testing.T) { checkMFA(t, s, id, admin.ID) })
	t.Run("ResetMFA", func(t *testing.T) { checkResetMFA(t, s, admin.ID) })
	t.Run("SSO", func(t *testing.T) { checkSSOLinks(t, s, id, admin.ID) })
}

func TestLegacySQLiteAccountSecurity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE users (
			id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, password_hash TEXT NOT NULL,
			created_at TEXT NOT NULL DEFAULT '2024-01-01T00:00:00Z'
		);
		INSERT INTO users (email,name,password_hash) VALUES ('admin@example.test','Admin','original');
		CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
		INSERT INTO settings (key,value) VALUES ('registration_enabled','YES'), ('sso_registration_enabled','1');`)
	legacy.Close()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewSqliteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	checkRegistrationSettings(t, store, "false")
	ctx := t.Context()
	if u, err := store.GetUserByID(ctx, 1); err != nil || !u.IsAdmin || !u.EmailVerified || u.PasswordHash != "original" {
		t.Fatalf("legacy admin: %+v, %v", u, err)
	}
	id, err := store.CreateUser(ctx, "new@example.test", "New", "new")
	if err != nil {
		t.Fatal(err)
	}
	if u, err := store.GetUserByID(ctx, id); err != nil || u.EmailVerified || u.IsAdmin {
		t.Fatalf("user inserted with legacy defaults: %+v, %v", u, err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE users SET is_admin=0"); err != nil {
		t.Fatal(err)
	}
	if err := store.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if u, err := store.GetUserByID(ctx, 1); err != nil || u.IsAdmin {
		t.Fatalf("restart promoted an existing user: %+v, %v", u, err)
	}
}

func checkAccountEmails(t *testing.T, s identityTestStore, adminID int) {
	ctx := t.Context()
	id, err := s.CreateUser(ctx, " New.User@EXAMPLE.test ", "New", "password")
	if err != nil {
		t.Fatal(err)
	}
	if u, err := s.GetUserByEmail(ctx, "New.User@EXAMPLE.test"); err != nil || u.ID != id || u.Email != "new.user@example.test" {
		t.Fatalf("normalized registration: %+v, %v", u, err)
	}

	// Older deployments could store accounts whose addresses differ only by case.
	if err := s.withTx(ctx, func(tx selectionTx) error {
		return tx.exec(ctx, `INSERT INTO users (email,name,password_hash) VALUES
			('Legacy@Example.test','Legacy','existing'),($1,'Whitespace','padded'),
			('DUP@example.test','First','one'),('Dup@EXAMPLE.test','Second','two')`, "\tPadded@Example.test\u00a0")
	}); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"legacy@example.test", "dup@example.test", "padded@example.test"} {
		if _, err := s.CreateUser(ctx, address, "Duplicate", "new"); err == nil {
			t.Fatalf("created duplicate user for %s", address)
		}
		if created, err := s.EnsureDefaultAdmin(ctx, address, "Admin", "new"); err != nil || created {
			t.Fatalf("bootstrap for %s: %t, %v", address, created, err)
		}
		if err := s.CreateInvitation(ctx, address, "collision", adminID, time.Now().Add(time.Hour)); !NoRow(err) {
			t.Fatalf("invitation for %s: %v", address, err)
		}
	}
	for address, password := range map[string]string{
		"  LEGACY@example.test ": "existing",
		"padded@example.test":    "padded",
		"DUP@example.test":       "one",
		"Dup@EXAMPLE.test":       "two",
	} {
		if u, err := s.GetUserByEmail(ctx, address); err != nil || u.PasswordHash != password || u.IsAdmin {
			t.Fatalf("legacy lookup %s: %+v, %v", address, u, err)
		}
	}
	if _, err := s.GetUserByEmail(ctx, "dup@example.test"); !NoRow(err) {
		t.Fatalf("ambiguous legacy address: %v", err)
	}
}

func checkInvitations(t *testing.T, s Store, adminID, other int) {
	ctx := t.Context()
	future := time.Now().Add(time.Hour)
	create := func(email, hash string, expiry time.Time) {
		t.Helper()
		if err := s.CreateInvitation(ctx, email, hash, adminID, expiry); err != nil {
			t.Fatal(err)
		}
	}
	reject := func(hash string) {
		t.Helper()
		if email, err := s.AcceptInvitation(ctx, hash, "Rejected", "wrong"); !NoRow(err) || email != "" {
			t.Fatalf("accepted %q: %q, %v", hash, email, err)
		}
	}
	if err := s.CreateInvitation(ctx, "admin@example.test", "admin", adminID, future); !NoRow(err) {
		t.Fatalf("existing account: %v", err)
	}
	create("expired@example.test", "expired", time.Now().Add(-time.Minute))
	reject("expired")
	create("revoked@example.test", "revoked", future)
	if err := s.RevokeInvitation(ctx, "revoked"); err != nil {
		t.Fatal(err)
	}
	reject("revoked")
	create("taken@example.test", "taken", future)
	taken, err := s.CreateUser(ctx, "TAKEN@example.test", "Taken", "original")
	if err != nil {
		t.Fatal(err)
	}
	reject("taken")
	if u, err := s.GetUserByID(ctx, taken); err != nil || u.EmailVerified || u.PasswordHash != "original" {
		t.Fatalf("existing account changed: %+v, %v", u, err)
	}
	create("new@example.test", "stale", future)
	create(" New@EXAMPLE.test ", "fresh", future)
	if err := s.CreateInvitation(ctx, "new@example.test", "unprivileged", other, future); !NoRow(err) {
		t.Fatalf("invitation replaced by non-admin: %v", err)
	}
	reject("unprivileged")
	reject("stale")
	if err := s.RevokeInvitation(ctx, "stale"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetUserByEmail(ctx, "new@example.test"); !NoRow(err) {
		t.Fatalf("user exists before redemption: %v", err)
	}
	type result struct {
		email string
		err   error
	}
	done := make(chan result, 2)
	for range 2 {
		go func() {
			email, err := s.AcceptInvitation(ctx, "fresh", "New", "chosen")
			done <- result{email, err}
		}()
	}
	a, b := <-done, <-done
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil || a.email != "new@example.test" || !NoRow(b.err) || b.email != "" {
		t.Fatalf("concurrent acceptance: %+v, %+v", a, b)
	}
	reject("fresh")
	u, err := s.GetUserByEmail(ctx, a.email)
	if err != nil || u.Name != "New" || !u.EmailVerified || u.IsAdmin || u.MustChangePassword || u.PasswordHash != "chosen" {
		t.Fatalf("invited user: %+v, %v", u, err)
	}
	orgs, err := s.GetOrganizationsByUserID(ctx, u.ID)
	if err != nil || len(orgs) != 1 || orgs[0].Role != "admin" || orgs[0].OrgName != "New's Org" || orgs[0].OrgType != "team" {
		t.Fatalf("invited user's organization: %+v, %v", orgs, err)
	}
}

func checkMFA(t *testing.T, s Store, id, other int) {
	ctx := t.Context()
	empty := MFAState{PasskeysJSON: "[]", RecoveryHashesJSON: "[]"}
	if got, err := s.GetMFA(ctx, id); err != nil || got != empty {
		t.Fatalf("initial state: %+v, %v", got, err)
	}
	state := MFAState{EmailEnabled: true, PasskeysJSON: `[{"id":"example"}]`, RecoveryHashesJSON: `["digest"]`}
	assertNoDigest(t, state)
	for version := int64(0); version <= 1; version++ {
		done := make(chan error, 2)
		for range 2 {
			go func() { done <- s.SaveMFA(ctx, id, state) }()
		}
		a, b := <-done, <-done
		if a != nil {
			a, b = b, a
		}
		if a != nil || !errors.Is(b, ErrMFAConflict) {
			t.Fatalf("concurrent saves at version %d: %v, %v", version, a, b)
		}
		state.Version++
		if got, err := s.GetMFA(ctx, id); err != nil || got != state {
			t.Fatalf("stored state: %+v, %v", got, err)
		}
		state.RecoveryHashesJSON = "[]"
	}
	if got, err := s.GetMFA(ctx, other); err != nil || got != empty {
		t.Fatalf("other user: %+v, %v", got, err)
	}
	if err := s.SaveMFA(ctx, other, state); !errors.Is(err, ErrMFAConflict) {
		t.Fatalf("update missing state: %v", err)
	}
	if err := s.SaveMFA(ctx, id, MFAState{Version: state.Version}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMFA(ctx, id, state); !errors.Is(err, ErrMFAConflict) {
		t.Fatalf("restored disabled factors: %v", err)
	}
	empty.Version = state.Version + 1
	if got, err := s.GetMFA(ctx, id); err != nil || got != empty {
		t.Fatalf("disabled state: %+v, %v", got, err)
	}
}

func checkSSOLinks(t *testing.T, s Store, id, other int) {
	ctx := t.Context()
	if _, err := s.GetSSOUserID(ctx, "issuer", "subject"); !NoRow(err) {
		t.Fatalf("unlinked subject: %v", err)
	}
	for range 2 {
		if err := s.LinkSSOUser(ctx, "issuer", "subject", id); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.LinkSSOUser(ctx, "issuer", "subject", other); !NoRow(err) {
		t.Fatalf("reassigned subject: %v", err)
	}
	if err := s.LinkSSOUser(ctx, "issuer", "another", id); !NoRow(err) {
		t.Fatalf("reassigned account: %v", err)
	}
	if err := s.LinkSSOUser(ctx, "second", "subject", other); err != nil {
		t.Fatal(err)
	}
	for issuer, want := range map[string]int{"issuer": id, "second": other} {
		if got, err := s.GetSSOUserID(ctx, issuer, "subject"); err != nil || got != want {
			t.Fatalf("%s user = %d, %v, want %d", issuer, got, err, want)
		}
	}
}

func checkResetMFA(t *testing.T, s Store, other int) {
	ctx := t.Context()
	id, err := s.CreateUser(ctx, "reset@example.test", "Reset", "password")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkUserEmailVerified(ctx, id); err != nil {
		t.Fatal(err)
	}
	factors := MFAState{EmailEnabled: true, PasskeysJSON: `[{"id":"key"}]`, RecoveryHashesJSON: `["digest"]`}
	expiry := time.Now().Add(time.Hour)
	for prefix, uid := range map[string]int{"target": id, "other": other} {
		if err := s.SaveMFA(ctx, uid, factors); err != nil {
			t.Fatal(err)
		}
		for _, origin := range []string{"cli", "console", "legacy"} {
			session := LoginSession{ID: prefix + origin, UserID: uid, Origin: origin, ExpiresAt: expiry}
			if err := s.CreateSession(ctx, session, prefix+origin+"-hash"); err != nil {
				t.Fatal(err)
			}
		}
		for _, kind := range []string{"refresh", "password_reset", "email_verification"} {
			if err := s.CreateAccountToken(ctx, uid, prefix+kind, kind, expiry); err != nil {
				t.Fatal(err)
			}
		}
	}
	factors.Version = 1
	if err := s.ResetMFA(ctx, id, 0); !errors.Is(err, ErrMFAConflict) {
		t.Fatalf("stale reset: %v", err)
	}
	if got, err := s.GetMFA(ctx, id); err != nil || got != factors {
		t.Fatalf("factors after stale reset: %+v, %v", got, err)
	}
	if list, err := s.ListSessions(ctx, id); err != nil || len(list) != 3 {
		t.Fatalf("sessions after stale reset: %+v, %v", list, err)
	}
	if err := s.ResetMFA(ctx, id, factors.Version); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMFA(ctx, id, factors); !errors.Is(err, ErrMFAConflict) {
		t.Fatalf("stale factor restored after reset: %v", err)
	}
	cleared := MFAState{Version: 2, PasskeysJSON: "[]", RecoveryHashesJSON: "[]"}
	if got, err := s.GetMFA(ctx, id); err != nil || got != cleared {
		t.Fatalf("reset factors: %+v, %v", got, err)
	}
	if got, err := s.GetMFA(ctx, other); err != nil || got != factors {
		t.Fatalf("other factors: %+v, %v", got, err)
	}
	if u, err := s.GetUserByID(ctx, id); err != nil || u.Email != "reset@example.test" || !u.EmailVerified || u.PasswordHash != "password" {
		t.Fatalf("user after reset: %+v, %v", u, err)
	}
	for _, origin := range []string{"cli", "console", "legacy"} {
		if _, err := s.UseSession(ctx, id, "target"+origin); !NoRow(err) {
			t.Fatalf("%s session after reset: %v", origin, err)
		}
		if _, err := s.FindRefreshSession(ctx, "target"+origin+"-hash"); !NoRow(err) {
			t.Fatalf("%s refresh after reset: %v", origin, err)
		}
		if session, err := s.FindRefreshSession(ctx, "other"+origin+"-hash"); err != nil || session.UserID != other {
			t.Fatalf("other %s session after reset: %+v, %v", origin, session, err)
		}
	}
	if _, err := s.ConsumeAccountToken(ctx, "targetrefresh", "refresh"); !NoRow(err) {
		t.Fatalf("legacy refresh after reset: %v", err)
	}
	for _, kind := range []string{"password_reset", "email_verification"} {
		if _, err := s.ConsumeAccountToken(ctx, "target"+kind, kind); err != nil {
			t.Fatalf("%s token after reset: %v", kind, err)
		}
	}
	if _, err := s.ConsumeAccountToken(ctx, "otherrefresh", "refresh"); err != nil {
		t.Fatalf("other legacy refresh after reset: %v", err)
	}
}
