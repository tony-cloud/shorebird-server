package updater

import (
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
)

// Older supervisors preserve Previous when promoting a trial but drop unknown
// journal fields. Policy2 also requires an empty users table for bootstrap.
// Older builds may recreate the original admin after an email change.
func (i FileInstaller) policyBackupPrefix() string {
	return filepath.Base(i.Executable) + ".previous-policy2-"
}

func (i FileInstaller) compatibleBackup(name string) bool {
	suffix, ok := strings.CutPrefix(name, i.policyBackupPrefix())
	if !ok {
		return false
	}
	_, err := strconv.ParseUint(suffix, 10, 64)
	return err == nil
}

// TrialWriteGuard returns nil when the server can accept writes
// immediately. Otherwise the caller must consult it before each mutation.
// Only promotion of this trial ends the watchdog's legacy rollback window.
func (i FileInstaller) TrialWriteGuard() func() bool {
	if i.Executable == "" {
		return func() bool { return false }
	}
	trial, err := i.loadTransaction()
	if err != nil {
		return func() bool { return false }
	}
	if trial == nil || trial.State == stateRolledBack {
		return nil
	}
	// The supervisor's rename is visible before its directory sync completes.
	// Make the promotion durable before a write can reach a separate database.
	dir := filepath.Dir(i.Executable)
	if trial.State == stateHealthy && (i.compatibleBackup(trial.Previous) || syncDir(dir) == nil) {
		return nil
	}
	hash, err := fileHash(i.Executable)
	if err != nil || hash != trial.NewHash || trial.NewVersion != i.CurrentVersion {
		return func() bool { return false }
	}
	if i.compatibleBackup(trial.Previous) {
		return nil
	}
	var promoted atomic.Bool
	return func() bool {
		if promoted.Load() {
			return true
		}
		current, err := i.loadTransaction()
		if err != nil || current == nil || current.State != stateHealthy ||
			current.NewHash != trial.NewHash || current.OldHash != trial.OldHash ||
			current.Previous != trial.Previous || current.NewVersion != trial.NewVersion ||
			current.OldVersion != trial.OldVersion || syncDir(dir) != nil {
			return false
		}
		promoted.Store(true)
		return true
	}
}
