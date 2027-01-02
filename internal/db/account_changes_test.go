package db

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAccountChanges(t *testing.T) {
	runAccountStores(t, checkAccountChanges)
}

func runAccountStores(t *testing.T, check func(*testing.T, identityTestStore, Store, func() error)) {
	t.Run("SQLite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "accounts.db")
		open := func() *SqliteStore {
			s, err := NewSqliteStore(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			return s
		}
		s, other := open(), open()
		check(t, s, other, func() error { return s.migrate(t.Context()) })
	})
	t.Run("Postgres", func(t *testing.T) {
		s, _, _ := postgresSchema(t)
		migrate := func() error {
			_, err := s.Migrate(t.Context())
			return err
		}
		if err := migrate(); err != nil {
			t.Fatal(err)
		}
		check(t, s, s, migrate)
	})
}

func checkAccountChanges(t *testing.T, s identityTestStore, other Store, migrate func() error) {
	ctx := t.Context()
	const old = "admin@example.test"
	const email = "updated@example.test"
	if created, err := s.EnsureDefaultAdmin(ctx, old, "Admin", "password"); err != nil || !created {
		t.Fatalf("bootstrap = %t, %v", created, err)
	}
	u, err := s.GetUserByEmail(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	id := u.ID
	orgs, err := s.GetOrganizationsByUserID(ctx, id)
	if err != nil || len(orgs) != 1 {
		t.Fatalf("organizations = %+v, %v", orgs, err)
	}
	expiry := time.Now().Add(time.Hour)
	if err := s.CreateSession(ctx, LoginSession{ID: "session", UserID: id, Origin: "console", ExpiresAt: expiry}, "session-hash"); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkSSOUserByEmail(ctx, "provider", "subject", id, old); err != nil {
		t.Fatal(err)
	}
	factors := MFAState{EmailEnabled: true, PasskeysJSON: `[{"id":"key"}]`, RecoveryHashesJSON: `["digest"]`}
	if err := s.SaveMFA(ctx, id, factors); err != nil {
		t.Fatal(err)
	}
	factors.Version++
	if err := s.CreateInvitation(ctx, email, "obsolete", id, expiry); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"email_verification", "password_reset"} {
		if err := s.CreateEmailToken(ctx, id, old, kind, kind, expiry); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateAccountToken(ctx, id, "refresh", "refresh", expiry); err != nil {
		t.Fatal(err)
	}
	if err := s.withTx(ctx, func(tx selectionTx) error {
		return tx.exec(ctx, `INSERT INTO users (email,name,password_hash) VALUES ($1,'Legacy','hash')`, "\tLegacy@Example.test\u00a0")
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		old, hash, next string
		version         int64
		want            error
	}{
		{"Admin@example.test", "password", email, 1, ErrAccountChanged},
		{old, "stale", email, 1, ErrAccountChanged},
		{old, "password", email, 0, ErrAccountChanged},
		{old, "password", email, 2, ErrAccountChanged},
		{old, "password", " LEGACY@EXAMPLE.test ", 1, ErrEmailInUse},
		{old, "password", old, 1, ErrEmailInUse},
	} {
		if err := s.ChangeUserEmail(ctx, id, tc.old, tc.hash, tc.next, tc.version); !errors.Is(err, tc.want) {
			t.Fatalf("change to %q = %v, want %v", tc.next, err, tc.want)
		}
	}
	if err := s.ChangeUserEmail(ctx, -1, old, "password", email, 1); !NoRow(err) {
		t.Fatalf("missing account = %v", err)
	}
	if err := s.ChangeUserEmail(ctx, id, old, "password", " Updated@Example.TEST ", 1); err != nil {
		t.Fatal(err)
	}
	if err := migrate(); err != nil {
		t.Fatal(err)
	}
	if created, err := s.EnsureDefaultAdmin(ctx, old, "Bootstrap", "replacement"); err != nil || created {
		t.Fatalf("bootstrap after rename = %t, %v", created, err)
	}
	if _, err := s.GetUserByEmail(ctx, old); !NoRow(err) {
		t.Fatalf("old address after restart = %v", err)
	}
	u.Email = email
	if got, err := s.GetUserByEmail(ctx, email); err != nil || *got != *u {
		t.Fatalf("identity after rename = %+v, %v, want %+v", got, err, u)
	}
	if role, err := s.GetOrganizationRole(ctx, id, orgs[0].OrgID); err != nil || role != "admin" {
		t.Fatalf("membership after rename = %s, %v", role, err)
	}
	if got, err := s.FindRefreshSession(ctx, "session-hash"); err != nil || got.UserID != id {
		t.Fatalf("session after rename = %+v, %v", got, err)
	}
	if _, err := s.ConsumeAccountToken(ctx, "refresh", "refresh"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSSOUserID(ctx, "provider", "subject"); err != nil || got != id {
		t.Fatalf("SSO after rename = %d, %v", got, err)
	}
	if err := s.LinkSSOUserByEmail(ctx, "another", "subject", id, old); !NoRow(err) {
		t.Fatalf("stale SSO linkage = %v", err)
	}
	if err := s.SaveMFA(ctx, id, factors); !errors.Is(err, ErrMFAConflict) {
		t.Fatalf("stale enrollment = %v", err)
	}
	factors.Version++
	if got, err := s.GetMFA(ctx, id); err != nil || got != factors {
		t.Fatalf("factors after rename = %+v, %v", got, err)
	}
	if err := s.ResetPasswordWithToken(ctx, "password_reset", "new"); !NoRow(err) {
		t.Fatalf("old password reset = %v", err)
	}
	if err := s.VerifyEmailWithToken(ctx, "email_verification"); !NoRow(err) {
		t.Fatalf("old verification = %v", err)
	}
	if err := s.CreateEmailToken(ctx, id, old, "stale", "password_reset", expiry); !NoRow(err) {
		t.Fatalf("late token issuance = %v", err)
	}
	if err := s.CreateEmailToken(ctx, id, email, "reset", "password_reset", expiry); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetPasswordWithToken(ctx, "reset", "reset-hash"); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetPasswordWithToken(ctx, "reset", "replay"); !NoRow(err) {
		t.Fatalf("reset replay = %v", err)
	}
	factors.Version++
	if got, err := s.GetMFA(ctx, id); err != nil || got != factors {
		t.Fatalf("factors after reset = %+v, %v", got, err)
	}
	if err := s.UpdateUserPassword(ctx, id, "changed-hash"); err != nil {
		t.Fatal(err)
	}
	factors.Version++
	if got, err := s.GetMFA(ctx, id); err != nil || got != factors {
		t.Fatalf("factors after password change = %+v, %v", got, err)
	}
	if err := s.ChangeUserEmail(ctx, id, email, "changed-hash", "final@example.test", factors.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptInvitation(ctx, "obsolete", "Stale", "stale"); !NoRow(err) {
		t.Fatalf("invitation restored after second rename = %v", err)
	}
	t.Run("ConcurrentAddressClaims", func(t *testing.T) { checkConcurrentAddressClaims(t, s, other, id) })
	t.Run("ServerAdmins", func(t *testing.T) { checkAdminChanges(t, s, other, id) })
	t.Run("PasswordRace", func(t *testing.T) { checkPasswordRace(t, s, other) })
}

func concurrentAccountWrites(a, b func() error) (error, error) {
	start := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		<-start
		done <- a()
	}()
	close(start)
	second := b()
	return <-done, second
}

func checkAdminChanges(t *testing.T, s, other Store, admin int) {
	ctx := t.Context()
	email := "second@example.test"
	id, err := s.CreateUser(ctx, email, "Second", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ChangeUserEmail(ctx, id, email, "hash", "unverified@example.test", 0); !errors.Is(err, ErrAccountChanged) {
		t.Fatalf("unverified rename = %v", err)
	}
	if err := s.SetUserAdminBy(ctx, admin, id, true); !errors.Is(err, ErrUnverifiedAdmin) {
		t.Fatalf("unverified grant = %v", err)
	}
	if err := s.SetUserAdminBy(ctx, admin, -1, true); !NoRow(err) {
		t.Fatalf("missing target = %v", err)
	}
	if err := s.SetUserAdminBy(ctx, 0, admin, false); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("missing actor = %v", err)
	}
	if err := s.SetUserAdmin(ctx, admin, false); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("direct final demotion = %v", err)
	}
	if err := s.CreateEmailToken(ctx, id, email, "verify", "email_verification", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyEmailWithToken(ctx, "verify"); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyEmailWithToken(ctx, "verify"); !NoRow(err) {
		t.Fatalf("verification replay = %v", err)
	}
	if err := s.SetUserAdminBy(ctx, admin, id, true); err != nil {
		t.Fatal(err)
	}
	for _, cross := range []bool{true, false} {
		left, right := admin, id
		want := ErrLastAdmin
		if cross {
			left, right, want = right, left, ErrNotAdmin
		}
		a, b := concurrentAccountWrites(
			func() error { return s.SetUserAdminBy(ctx, admin, left, false) },
			func() error { return other.SetUserAdminBy(ctx, id, right, false) },
		)
		if a != nil {
			a, b, left, right = b, a, right, left
		}
		if a != nil || !errors.Is(b, want) {
			t.Fatalf("cross=%t: demotion results %v, %v, want one success and %v", cross, a, b, want)
		}
		if err := s.SetUserAdminBy(ctx, left, left, true); !errors.Is(err, ErrNotAdmin) {
			t.Fatalf("demoted actor granted access: %v", err)
		}
		if err := s.SetUserAdminBy(ctx, right, right, false); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("last administrator demoted: %v", err)
		}
		if err := s.SetUserAdminBy(ctx, right, left, true); err != nil {
			t.Fatal(err)
		}
	}
}

func checkConcurrentAddressClaims(t *testing.T, s, other Store, admin int) {
	ctx := t.Context()
	expiry := time.Now().Add(time.Hour)
	for _, kind := range []string{"registration", "accept", "invite", "issue", "reset", "enroll"} {
		t.Run(kind, func(t *testing.T) {
			old, next := kind+"@old.test", kind+"@next.test"
			id, err := s.CreateUser(ctx, old, kind, "hash")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.MarkUserEmailVerified(ctx, id); err != nil {
				t.Fatal(err)
			}
			var competing func() error
			switch kind {
			case "registration":
				competing = func() error {
					_, err := other.CreateUser(ctx, next, "Registered", "another")
					return err
				}
			case "accept":
				if err := s.CreateInvitation(ctx, next, kind, admin, expiry); err != nil {
					t.Fatal(err)
				}
				competing = func() error {
					_, err := other.AcceptInvitation(ctx, kind, "Invited", "another")
					return err
				}
			case "invite":
				competing = func() error { return other.CreateInvitation(ctx, next, kind, admin, expiry) }
			case "issue":
				competing = func() error { return other.CreateEmailToken(ctx, id, old, kind, "password_reset", expiry) }
			case "reset":
				if err := s.CreateEmailToken(ctx, id, old, kind, "password_reset", expiry); err != nil {
					t.Fatal(err)
				}
				competing = func() error { return other.ResetPasswordWithToken(ctx, kind, "reset-hash") }
			case "enroll":
				competing = func() error { return other.SaveMFA(ctx, id, MFAState{EmailEnabled: true}) }
			}
			change, race := concurrentAccountWrites(
				func() error { return s.ChangeUserEmail(ctx, id, old, "hash", next, 0) }, competing,
			)
			switch kind {
			case "registration", "accept":
				if !(change == nil && NoRow(race) || errors.Is(change, ErrEmailInUse) && race == nil) {
					t.Fatalf("address claim: rename = %v, competitor = %v", change, race)
				}
			case "invite", "issue":
				if change != nil || (race != nil && !NoRow(race)) {
					t.Fatalf("issuance: rename = %v, competitor = %v", change, race)
				}
				if err := s.ResetPasswordWithToken(ctx, kind, "stale"); !NoRow(err) {
					t.Fatalf("stale reset = %v", err)
				}
				if err := s.ChangeUserEmail(ctx, id, next, "hash", old, 1); err != nil {
					t.Fatal(err)
				}
				if _, err := s.AcceptInvitation(ctx, kind, "Stale", "stale"); !NoRow(err) {
					t.Fatalf("stale invitation = %v", err)
				}
			case "reset", "enroll":
				if !(change == nil && (NoRow(race) || errors.Is(race, ErrMFAConflict)) || errors.Is(change, ErrAccountChanged) && race == nil) {
					t.Fatalf("rename = %v, competitor = %v", change, race)
				}
				current, err := s.GetUserByID(ctx, id)
				if err != nil || (change == nil && (current.Email != next || current.PasswordHash != "hash")) ||
					(race == nil && (current.Email != old || kind == "reset" && current.PasswordHash != "reset-hash")) {
					t.Fatalf("inconsistent identity = %+v, %v", current, err)
				}
			}
			want := int64(1)
			if errors.Is(change, ErrEmailInUse) {
				want = 0
			} else if kind == "invite" || kind == "issue" {
				want = 2
			}
			if state, err := s.GetMFA(ctx, id); err != nil || state.Version != want {
				t.Fatalf("MFA version after race = %+v, %v", state, err)
			}
		})
	}
}

func checkPasswordRace(t *testing.T, s, other Store) {
	ctx := t.Context()
	const email = "password@example.test"
	id, err := s.CreateUser(ctx, email, "Password", "initial")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateUserPasswordIfCurrent(ctx, -1, "initial", "missing"); !NoRow(err) {
		t.Fatalf("missing account = %v", err)
	}
	if err := s.UpdateUserPasswordIfCurrent(ctx, id, "initial", "current"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateEmailToken(ctx, id, email, "password-race", "password_reset", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	change, reset := concurrentAccountWrites(
		func() error { return s.UpdateUserPasswordIfCurrent(ctx, id, "current", "change") },
		func() error { return other.ResetPasswordWithToken(ctx, "password-race", "reset") },
	)
	if reset != nil || (change != nil && !errors.Is(change, ErrAccountChanged)) {
		t.Fatalf("change = %v, reset = %v", change, reset)
	}
	if err := s.UpdateUserPasswordIfCurrent(ctx, id, "current", "stale"); !errors.Is(err, ErrAccountChanged) {
		t.Fatalf("stale password = %v", err)
	}
	if got, err := s.GetUserByID(ctx, id); err != nil || got.PasswordHash != "reset" {
		t.Fatalf("reset overwritten: %+v, %v", got, err)
	}
	want := int64(2)
	if change == nil {
		want++
	}
	if state, err := s.GetMFA(ctx, id); err != nil || state.Version != want {
		t.Fatalf("MFA after password race = %+v, %v, want version %d", state, err, want)
	}
}
