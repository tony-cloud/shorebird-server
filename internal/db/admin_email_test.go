package db

import (
	"errors"
	"testing"
	"time"
)

func TestAdminEmailRecovery(t *testing.T) {
	runAccountStores(t, checkAdminEmailRecovery)
}

func checkAdminEmailRecovery(t *testing.T, s identityTestStore, other Store, _ func() error) {
	ctx := t.Context()
	expiry := time.Now().Add(time.Hour)
	const actorEmail = "admin@example.test"
	const old = "pending@example.test"
	const next = "recovered@example.test"
	if created, err := s.EnsureDefaultAdmin(ctx, actorEmail, "Admin", "actor-hash"); err != nil || !created {
		t.Fatalf("bootstrap = %t, %v", created, err)
	}
	actor, err := s.GetUserByEmail(ctx, actorEmail)
	if err != nil || s.ClearMustChangePassword(ctx, actor.ID) != nil {
		t.Fatal("missing admin")
	}
	id, err := s.CreateUser(ctx, old, "User", "target-hash")
	if err != nil {
		t.Fatal(err)
	}
	for _, session := range []LoginSession{
		{ID: "acting", Origin: "console", UserID: actor.ID, ExpiresAt: expiry},
		{ID: "cli", Origin: "cli", UserID: actor.ID, ExpiresAt: expiry},
		{ID: "expired", Origin: "console", UserID: actor.ID, ExpiresAt: time.Now().Add(-time.Hour)},
		{ID: "target", Origin: "console", UserID: id, ExpiresAt: expiry},
	} {
		if err := s.CreateSession(ctx, session, session.ID+"-refresh"); err != nil {
			t.Fatal(err)
		}
	}
	change := AdminEmailChange{
		ActorID: actor.ID, SessionID: "acting", ActorPasswordHash: actor.PasswordHash,
		UserID: id, OldEmail: old, NewEmail: " Recovered@EXAMPLE.test ",
	}
	for _, sid := range []string{"target", "cli", "expired", "missing"} {
		bad := change
		bad.SessionID = sid
		if err := s.ChangeUserEmailBy(ctx, bad); !errors.Is(err, ErrNotAdmin) {
			t.Fatalf("change with %s session = %v", sid, err)
		}
		if err := s.MarkUserEmailVerifiedBy(ctx, actor.ID, sid, id, old); !errors.Is(err, ErrNotAdmin) {
			t.Fatalf("verify with %s session = %v", sid, err)
		}
	}
	if err := s.MarkUserEmailVerifiedBy(ctx, actor.ID, "acting", id, "Pending@example.test"); !errors.Is(err, ErrAccountChanged) {
		t.Fatalf("mismatched verification = %v", err)
	}
	if err := s.UpdateUserPassword(ctx, actor.ID, "fresh"); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangeUserEmailBy(ctx, change); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("stale admin password = %v", err)
	}
	change.ActorPasswordHash = "fresh"
	if err := s.withTx(ctx, func(tx selectionTx) error {
		return tx.exec(ctx, `INSERT INTO users (email,name,password_hash) VALUES ($1,'Legacy','hash')`, "Kate@example.test")
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		old, next string
		want      error
	}{
		{"Pending@example.test", next, ErrAccountChanged},
		{old, " Pending@EXAMPLE.test ", ErrAccountChanged},
		{old, " Admin@EXAMPLE.test ", ErrEmailInUse},
		{old, "kate@example.test", ErrEmailInUse},
	} {
		bad := change
		bad.OldEmail, bad.NewEmail = tc.old, tc.next
		if err := s.ChangeUserEmailBy(ctx, bad); !errors.Is(err, tc.want) {
			t.Fatalf("change to %q = %v, want %v", tc.next, err, tc.want)
		}
	}
	if u, err := s.GetUserByID(ctx, id); err != nil || u.Email != old || u.EmailVerified {
		t.Fatal("rejected change verified the account")
	}
	if _, err := s.FindRefreshSession(ctx, "target-refresh"); err != nil {
		t.Fatal("rejected change revoked the session")
	}
	if err := s.CreateInvitation(ctx, next, "invitation", actor.ID, expiry); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"email_verification", "password_reset", "refresh"} {
		if err := s.CreateAccountToken(ctx, id, kind, kind, expiry); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ChangeUserEmailBy(ctx, change); err != nil {
		t.Fatal(err)
	}
	if u, err := s.GetUserByEmail(ctx, next); err != nil || u.ID != id || u.PasswordHash != "target-hash" || !u.EmailVerified || u.IsAdmin {
		t.Fatal("pending user was not recovered intact")
	}
	if err := s.MarkUserEmailVerifiedBy(ctx, actor.ID, "acting", id, next); !errors.Is(err, ErrAccountChanged) {
		t.Fatalf("approval for already verified address = %v", err)
	}
	if err := s.ChangeUserEmailBy(ctx, change); !errors.Is(err, ErrAccountChanged) {
		t.Fatalf("replay = %v", err)
	}
	for _, kind := range []string{"email_verification", "password_reset", "refresh"} {
		if _, err := s.ConsumeAccountToken(ctx, kind, kind); !NoRow(err) {
			t.Fatalf("stale %s = %v", kind, err)
		}
	}
	if _, err := s.FindRefreshSession(ctx, "target-refresh"); !NoRow(err) {
		t.Fatalf("target refresh = %v", err)
	}
	if _, err := s.FindRefreshSession(ctx, "acting-refresh"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserAdminBy(ctx, actor.ID, id, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserAdminBy(ctx, id, actor.ID, false); err != nil {
		t.Fatal(err)
	}
	change.OldEmail, change.NewEmail, change.MFAVersion = next, old, 1
	if err := s.ChangeUserEmailBy(ctx, change); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("demoted actor = %v", err)
	}
	if err := s.MarkUserEmailVerifiedBy(ctx, actor.ID, "acting", id, next); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("demoted actor verification = %v", err)
	}
	if err := s.SetUserAdminBy(ctx, id, actor.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAccountToken(ctx, id, "legacy", "refresh", expiry); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeAccountToken(ctx, "legacy", "refresh"); err != nil {
		t.Fatal(err)
	}
	legacy := LoginSession{ID: "legacy-session", UserID: id, Origin: "legacy", ExpiresAt: expiry}
	recoverErr, exchangeErr := concurrentAccountWrites(
		func() error { return s.ChangeUserEmailBy(ctx, change) },
		func() error { return other.ExchangeLegacyRefresh(ctx, legacy, "legacy", "legacy-refresh") },
	)
	if recoverErr != nil || exchangeErr != nil && !NoRow(exchangeErr) {
		t.Fatalf("recovery = %v, exchange = %v", recoverErr, exchangeErr)
	}
	if _, err := s.FindRefreshSession(ctx, "legacy-refresh"); !NoRow(err) {
		t.Fatalf("legacy session survived recovery = %v", err)
	}
	if err := s.ExchangeLegacyRefresh(ctx, legacy, "legacy", "late"); !NoRow(err) {
		t.Fatalf("late legacy exchange = %v", err)
	}
	if _, err := s.AcceptInvitation(ctx, "invitation", "Invited", "new"); !NoRow(err) {
		t.Fatalf("obsolete invitation = %v", err)
	}
	change.OldEmail, change.NewEmail, change.MFAVersion = old, next, 2
	competing := change
	competing.NewEmail = "another@example.test"
	a, b := concurrentAccountWrites(
		func() error { return s.ChangeUserEmailBy(ctx, change) },
		func() error { return other.ChangeUserEmailBy(ctx, competing) },
	)
	if !(a == nil && errors.Is(b, ErrAccountChanged) || b == nil && errors.Is(a, ErrAccountChanged)) {
		t.Fatalf("competing changes = %v, %v", a, b)
	}
	if u, err := s.GetUserByID(ctx, id); err != nil || !u.EmailVerified || !u.IsAdmin || (a == nil && u.Email != next) || (b == nil && u.Email != competing.NewEmail) {
		t.Fatal("concurrent recovery changed admin access or lost the winning address")
	}
	if err := s.SetUserAdminBy(ctx, actor.ID, id, false); err != nil {
		t.Fatal(err)
	}
	change.UserID, change.OldEmail, change.NewEmail, change.MFAVersion = actor.ID, actorEmail, "self@example.test", 1
	if err := s.ChangeUserEmailBy(ctx, change); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FindRefreshSession(ctx, "acting-refresh"); !NoRow(err) {
		t.Fatalf("self session after recovery = %v", err)
	}
	if err := s.SetUserAdminBy(ctx, actor.ID, actor.ID, false); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("last verified admin after self recovery = %v", err)
	}
}
