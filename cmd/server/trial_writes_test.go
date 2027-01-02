package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shorebird-server/internal/updater"
	"github.com/shorebird-server/internal/version"
)

func TestLegacyTrialWritesWithInactiveUpdater(t *testing.T) {
	for _, backup := range []string{"server.previous-1", "server.previous-policy1-1"} {
		t.Run(backup, func(t *testing.T) {
			testLegacyTrialWrites(t, backup)
		})
	}
}

func testLegacyTrialWrites(t *testing.T, backup string) {
	exe := filepath.Join(t.TempDir(), "server")
	image := []byte("new")
	if err := os.WriteFile(exe, image, 0o600); err != nil {
		t.Fatal(err)
	}
	save := func(state string) {
		t.Helper()
		journal := fmt.Sprintf(`{"state":%q,"previous":%q,"old_version":"v1.0.0","new_version":%q,"new_hash":"%x","old_hash":"%x"}`,
			state, backup, version.Current(), sha256.Sum256(image), sha256.Sum256([]byte("old")))
		if err := os.WriteFile(exe+".update.json", []byte(journal), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := coreEnv{su: selfUpdate{executable: exe}, service: updater.NewInactive(updater.Plan{Mode: updater.ModeUnavailable}, version.Current(), updater.CurrentPlatform())}
	defer env.service.Close()
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	check := func(handler http.Handler, request string, want int) {
		t.Helper()
		method, path, _ := strings.Cut(request, " ")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		if rec.Code != want {
			t.Errorf("%s: got %d, want %d", request, rec.Code, want)
		}
		if want == http.StatusServiceUnavailable && (rec.Header().Get("Retry-After") == "" || !strings.Contains(rec.Body.String(), "update_trial_in_progress")) {
			t.Errorf("%s: missing retry guidance: %v %s", request, rec.Header(), rec.Body.String())
		}
	}
	const mutation = "PATCH /api/v1/apps/a"
	check(env.guardTrialWrites(next), mutation, http.StatusNoContent)
	save("trial")
	env.supervised = true
	handler := env.guardTrialWrites(next)
	for _, request := range []string{
		"GET /health", "HEAD /api/v1/apps", "OPTIONS /api/v1/apps", "GET /api/v1/admin/server/update",
		"POST /auth/login", "POST /auth/token", "POST /auth/refresh",
		"POST /api/v1/patches/check?x=1", "POST /api/v1/patches/events", "POST /api/v1/patches/update-authority",
		"POST /api/v1/patches/key-challenges", "POST /api/v1/patches/key-redemptions",
		"PUT /api/v1/admin/server/update", "POST /api/v1/admin/server/update/check",
		"POST /api/v1/admin/server/update/rollback", "POST /api/v1/server/update/local",
	} {
		check(handler, request, http.StatusNoContent)
	}
	for _, request := range []string{
		mutation, "POST /api/v1/apps", "DELETE /api/v1/apps/a",
		"PUT /api/v1/apps/a/releases/r/patches/p/rollout", "POST /api/v1/apps/a/patches/promote",
		"POST /api/v1/patches/check/other", "POST /api/v1/patches/check%2fother", "DELETE /api/v1/patches/events",
		"POST /auth/register", "PUT /storage/upload/s/key", "POST /api/v1/admin/server/update/other",
	} {
		check(handler, request, http.StatusServiceUnavailable)
	}
	// An operator stops the trial and restarts with SERVER_SELF_UPDATE=off.
	env.supervised = false
	disabled := env.guardTrialWrites(next)
	check(disabled, mutation, http.StatusServiceUnavailable)
	check(disabled, "GET /health", http.StatusNoContent)
	if err := os.WriteFile(exe+".update.json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(env.guardTrialWrites(next), mutation, http.StatusServiceUnavailable)
	save("trial")
	env.supervised = true
	handler = env.guardTrialWrites(next)
	writes := []string{
		mutation, "POST /api/v1/users/me/email/begin", "POST /api/v1/users/me/email/finish",
		"POST /api/v1/admin/users/1/admin",
	}
	for _, request := range writes {
		check(handler, request, http.StatusServiceUnavailable)
	}
	save("healthy")
	for _, request := range writes {
		check(handler, request, http.StatusNoContent)
	}
}
