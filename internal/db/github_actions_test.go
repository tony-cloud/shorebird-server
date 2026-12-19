package db

import (
	"path/filepath"
	"testing"
	"time"
)

func TestGitHubActionsStore(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "actions.db")
		store, err := NewSqliteStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		live := checkGitHubActionsStore(t, store)
		store.Close()
		reopened, err := NewSqliteStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		checkPersistedGrant(t, reopened, live)
	})
	t.Run("Postgres", func(t *testing.T) {
		store, _, _ := postgresSchema(t)
		if _, err := store.Migrate(t.Context()); err != nil {
			t.Fatal(err)
		}
		live := checkGitHubActionsStore(t, store)
		if result, err := store.Migrate(t.Context()); err != nil || len(result.Applied) != 0 {
			t.Fatalf("migration rerun: %+v, %v", result, err)
		}
		checkPersistedGrant(t, store, live)
	})
}

func checkPersistedGrant(t *testing.T, s Store, live GitHubActionsExchange) {
	t.Helper()
	if _, err := s.UseGitHubActionsToken(t.Context(), live.TokenHash, live.Audience); err != nil {
		t.Fatal(err)
	}
	live.TokenHash = "new-token-digest"
	if err := s.ExchangeGitHubActions(t.Context(), live); !NoRow(err) {
		t.Fatalf("replay after migration: %v", err)
	}
}

func checkGitHubActionsStore(t *testing.T, s identityTestStore) GitHubActionsExchange {
	ctx := t.Context()
	exec := func(q string, args ...any) {
		t.Helper()
		if err := s.withTx(ctx, func(tx selectionTx) error { return tx.exec(ctx, q, args...) }); err != nil {
			t.Fatal(err)
		}
	}
	number := func(q string, args ...any) int64 {
		t.Helper()
		var n int64
		if err := s.withTx(ctx, func(tx selectionTx) error { return tx.row(ctx, q, args...).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	account := func(org int) int64 {
		t.Helper()
		return number(`INSERT INTO service_accounts(organization_id,name,role) VALUES($1,'deploy','developer') RETURNING id`, org)
	}
	rule := func(id int64, env, ref any) int64 {
		t.Helper()
		return number(`INSERT INTO service_account_trust_rules
            (account_id,repository_owner,repository_owner_id,repository_name,workflow_path,environment,ref_pattern)
            VALUES($1,'Team',4294967296,'App','.github/workflows/Release.yml',$2,$3) RETURNING id`, id, env, ref)
	}
	exec("INSERT INTO organizations(id,name,type) VALUES(1,'Team','team'),(2,'Other','team')")
	first, second := account(1), account(2)
	exact := rule(first, "Staging", "refs/heads/Release")
	rule(second, nil, nil)
	in := GitHubActionsExchange{
		OrganizationID: 1, Audience: "https://server.test/auth", OwnerID: 4294967296,
		Owner: "TEAM", Repository: "app", Workflow: ".github/workflows/Release.yml",
		Environment: "staging", Ref: "refs/heads/Release", ReplayHash: "job-digest", TokenHash: "bearer-digest",
		SubjectExpiresAt: time.Now().Add(5 * time.Minute),
	}
	deny := func(job GitHubActionsExchange) {
		t.Helper()
		if err := s.ExchangeGitHubActions(ctx, job); !NoRow(err) {
			t.Fatalf("expected denial, got %v", err)
		}
	}
	grant := func(job GitHubActionsExchange) {
		t.Helper()
		if err := s.ExchangeGitHubActions(ctx, job); err != nil {
			t.Fatal(err)
		}
	}
	rejectToken := func(hash, audience string) {
		t.Helper()
		if _, err := s.UseGitHubActionsToken(ctx, hash, audience); !NoRow(err) {
			t.Fatalf("expected bearer rejection, got %v", err)
		}
	}
	noTimestamps := func(t *testing.T) {
		t.Helper()
		if number("SELECT COUNT(*) FROM service_accounts WHERE last_auth_at IS NOT NULL") != 0 ||
			number("SELECT COUNT(*) FROM service_account_trust_rules WHERE last_used_at IS NOT NULL") != 0 {
			t.Fatal("unexpected authentication timestamps")
		}
	}

	for name, alter := range map[string]func(*GitHubActionsExchange){
		"Project":            func(j *GitHubActionsExchange) { j.OrganizationID = 3 },
		"OwnerID":            func(j *GitHubActionsExchange) { j.OwnerID++ },
		"Owner":              func(j *GitHubActionsExchange) { j.Owner = "Another" },
		"Repository":         func(j *GitHubActionsExchange) { j.Repository = "Other" },
		"WorkflowCase":       func(j *GitHubActionsExchange) { j.Workflow = ".github/workflows/release.yml" },
		"MissingEnvironment": func(j *GitHubActionsExchange) { j.Environment = "" },
		"Environment":        func(j *GitHubActionsExchange) { j.Environment = "Production" },
		"RefCase":            func(j *GitHubActionsExchange) { j.Ref = "refs/heads/release" },
		"RefSuffix":          func(j *GitHubActionsExchange) { j.Ref += "-1" },
		"Expired":            func(j *GitHubActionsExchange) { j.SubjectExpiresAt = time.Now() },
	} {
		t.Run(name, func(t *testing.T) {
			job := in
			alter(&job)
			if err := s.ExchangeGitHubActions(ctx, job); !NoRow(err) {
				t.Fatalf("expected denial, got %v", err)
			}
		})
	}
	other := account(1)
	rule(other, nil, nil)
	deny(in)
	noTimestamps(t)
	exec("DELETE FROM service_accounts WHERE id=$1", other)
	prefix := rule(first, nil, "refs/heads/Rel*")
	start := time.Now()
	grant(in)
	if number("SELECT id FROM service_accounts WHERE last_auth_at IS NOT NULL") != first ||
		number("SELECT COUNT(*) FROM service_account_trust_rules WHERE last_used_at IS NOT NULL") != 1 ||
		number("SELECT id FROM service_account_trust_rules WHERE last_used_at IS NOT NULL") != exact {
		t.Fatal("only the selected account and oldest matching rule should be marked used")
	}
	expiry := number(`SELECT expires_ms FROM github_actions_grants WHERE replay_hash=$1 AND token_hash=$2 AND rule_id=$3
        AND account_id=$4 AND organization_id=1 AND replay_until_ms>=expires_ms`, in.ReplayHash, in.TokenHash, exact, first)
	if expiry < start.Add(GitHubActionsLifetime).UnixMilli() || expiry > time.Now().Add(GitHubActionsLifetime).UnixMilli() {
		t.Fatal("incorrect grant expiry")
	}
	if number("SELECT COUNT(*) FROM auth_sessions") != 0 || number("SELECT COUNT(*) FROM api_keys") != 0 {
		t.Fatal("exchange created a session or API key")
	}

	exec("UPDATE service_accounts SET last_auth_at=NULL")
	exec("UPDATE service_account_trust_rules SET last_used_at=NULL")
	replay := in
	replay.TokenHash = "another-bearer-digest"
	deny(replay)
	replay.OrganizationID = 2
	deny(replay)
	collision := in
	collision.ReplayHash = "new-job-digest"
	if err := s.ExchangeGitHubActions(ctx, collision); err == nil || NoRow(err) {
		t.Fatalf("expected a storage error on bearer digest collision, got %v", err)
	}
	noTimestamps(t)
	rejectToken("unknown", in.Audience)
	rejectToken(in.TokenHash, in.Audience+"/")
	rejectToken(in.TokenHash, "")
	exec("UPDATE service_accounts SET role='viewer' WHERE id=$1", first)
	principal, err := s.UseGitHubActionsToken(ctx, in.TokenHash, in.Audience)
	if err != nil || principal.ID != first || principal.Organization.OrgID != 1 || principal.Organization.OrgName != "Team" ||
		principal.Organization.OrgType != "team" || principal.Organization.Role != "viewer" ||
		principal.Organization.CreatedAt.IsZero() || principal.Organization.UpdatedAt.IsZero() {
		t.Fatalf("live identity: %+v, %v", principal, err)
	}
	noTimestamps(t)
	if number("SELECT expires_ms FROM github_actions_grants WHERE token_hash=$1", in.TokenHash) != expiry {
		t.Fatal("use changed grant expiry")
	}
	exec("UPDATE service_accounts SET organization_id=2 WHERE id=$1", first)
	rejectToken(in.TokenHash, in.Audience)
	exec("UPDATE service_accounts SET organization_id=1 WHERE id=$1", first)
	exec("DELETE FROM service_account_trust_rules WHERE id=$1", exact)
	rule(first, "Staging", "refs/heads/Release")
	rejectToken(in.TokenHash, in.Audience)
	deny(replay)

	job := in
	job.ReplayHash, job.TokenHash = "prefix-job", "prefix-bearer"
	job.Environment, job.Ref = "", "refs/heads/release/1"
	deny(job)
	job.Ref = "refs/heads/Release/1"
	grant(job)
	if number("SELECT rule_id FROM github_actions_grants WHERE token_hash=$1", job.TokenHash) != prefix {
		t.Fatal("expected prefix rule")
	}
	exec("DELETE FROM service_accounts WHERE id=$1", first)
	rejectToken(job.TokenHash, job.Audience)
	job.OrganizationID, job.TokenHash = 2, "replayed-prefix"
	deny(job)

	replacement := account(1)
	rule(replacement, nil, nil)
	orgJob := in
	orgJob.ReplayHash, orgJob.TokenHash = "org-job", "org-bearer"
	grant(orgJob)
	exec("DELETE FROM organizations WHERE id=1")
	rejectToken(orgJob.TokenHash, orgJob.Audience)
	orgJob.OrganizationID, orgJob.TokenHash = 2, "replayed-org"
	deny(orgJob)
	if number("SELECT COUNT(*) FROM github_actions_grants WHERE rule_id IS NULL") != 3 {
		t.Fatal("revocation should retain replay history")
	}

	race := in
	race.OrganizationID, race.ReplayHash = 2, "race-job"
	results := make(chan error, 2)
	for _, hash := range []string{"race-first", "race-second"} {
		candidate := race
		candidate.TokenHash = hash
		go func() { results <- s.ExchangeGitHubActions(ctx, candidate) }()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || !NoRow(b) {
		t.Fatalf("concurrent exchanges: %v, %v", a, b)
	}
	exec("UPDATE github_actions_grants SET expires_ms=0 WHERE replay_hash=$1", race.ReplayHash)
	rejectToken("race-first", race.Audience)
	rejectToken("race-second", race.Audience)
	exec("UPDATE github_actions_grants SET expires_ms=0,replay_until_ms=0 WHERE rule_id IS NULL")
	live := race
	live.ReplayHash, live.TokenHash = "live-job", "live-bearer"
	live.Environment = ""
	grant(live)
	if number("SELECT COUNT(*) FROM github_actions_grants") != 2 {
		t.Fatal("cleanup must remove expired revocations and keep live replay records")
	}
	race.TokenHash = "race-replay"
	deny(race)
	return live
}
