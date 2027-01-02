package updater

import (
	"os"
	"strings"
	"testing"
)

func TestLegacyBackupNeverOfferedForManualRollback(t *testing.T) {
	for _, backup := range []string{"shorebird-server.previous-1", "shorebird-server.previous-policy1-1"} {
		for _, state := range []string{stateTrial, stateHealthy} {
			t.Run(backup+"/"+state, func(t *testing.T) {
				installer, oldHash, newHash := installedWithBackup(t, state, backup)
				s, restarts := newTestService(t, installer.CurrentVersion, &fakeSource{}, installer, newTestKey(t).trust)
				if previous, ok := installer.RollbackInfo(); ok || previous != "" || s.Status().RollbackVersion != "" {
					t.Fatal("incompatible rollback advertised")
				}
				if err := s.Rollback("v2.0.0", "v1.0.0"); err == nil || err.Error() != "rollback_unavailable" {
					t.Fatalf("service rollback: %v", err)
				}
				if err := installer.ManualRollback(); err == nil || err.Error() != "rollback_unavailable" {
					t.Fatalf("installer rollback: %v", err)
				}
				if hash, _ := fileHash(installer.Executable); hash != newHash || restarts.Load() != 0 {
					t.Fatal("refused rollback changed the running image")
				}
				if state == stateTrial {
					if err := installer.Rollback(); err != nil {
						t.Fatal(err)
					}
					if hash, _ := fileHash(installer.Executable); hash != oldHash || installer.JournalState() != stateRolledBack {
						t.Fatal("watchdog did not restore the legacy image")
					}
				}
			})
		}
	}
}

func TestTrialWriteGuardWaitsForMatchingPromotion(t *testing.T) {
	i, _, _ := installedWithBackup(t, stateTrial, "shorebird-server.previous-1")
	allowed := i.TrialWriteGuard()
	if allowed == nil || allowed() {
		t.Fatal("legacy trial allowed a write")
	}
	trial, err := i.loadTransaction()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(i.journalPath()); err != nil || allowed() {
		t.Fatalf("missing journal: %v", err)
	}
	if err := os.WriteFile(i.journalPath(), []byte("{"), 0o600); err != nil || allowed() {
		t.Fatalf("invalid journal: %v", err)
	}
	for _, alter := range []func(*transaction){
		func(tx *transaction) { tx.State = stateRolledBack },
		func(tx *transaction) { tx.State = "unknown" },
		func(tx *transaction) { tx.NewHash = strings.Repeat("0", 64) },
		func(tx *transaction) { tx.OldHash = strings.Repeat("0", 64) },
		func(tx *transaction) { tx.Previous += "9" },
		func(tx *transaction) { tx.NewVersion = "v3.0.0" },
	} {
		other := *trial
		other.State = stateHealthy
		alter(&other)
		if err := i.saveTransaction(&other); err != nil {
			t.Fatal(err)
		}
		if allowed() {
			t.Fatalf("unrelated journal released guard: %+v", other)
		}
	}
	trial.State = stateHealthy
	if err := i.saveTransaction(trial); err != nil || !allowed() || i.TrialWriteGuard() != nil {
		t.Fatalf("matching promotion did not release guard: %v", err)
	}
}

func TestTrialWriteGuardStartup(t *testing.T) {
	i, _, _ := installedFixture(t, stateTrial)
	if i.TrialWriteGuard() != nil {
		t.Fatal("same-generation trial blocked")
	}
	for _, name := range []string{"shorebird-server.previous-policy2-", "shorebird-server.previous-policy2-other", "shorebird-server.previous-policy3-1"} {
		if i.compatibleBackup(name) {
			t.Errorf("accepted unknown backup %s", name)
		}
	}
	if err := os.WriteFile(i.journalPath(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if guard := i.TrialWriteGuard(); guard == nil || guard() {
		t.Fatal("invalid startup journal allowed writes")
	}
	if err := os.Remove(i.journalPath()); err != nil || i.TrialWriteGuard() != nil {
		t.Fatalf("clean installation: %v", err)
	}
}
