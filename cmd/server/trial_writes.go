package main

import "net/http"

// A trial survives restarts. Even if supervision is temporarily disabled,
// the watchdog can still restore the previous binary when it resumes.
func (env *coreEnv) guardTrialWrites(next http.Handler) http.Handler {
	allowed := env.su.installer().TrialWriteGuard()
	if allowed == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if trialSafeRequest(r) || allowed() {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Retry-After", "5")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"code":"update_trial_in_progress","message":"Writes are paused during the server update. Try again after the trial."}`))
	})
}

func trialSafeRequest(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	case http.MethodPut:
		return r.URL.EscapedPath() == "/api/v1/admin/server/update"
	case http.MethodPost:
		switch r.URL.EscapedPath() {
		case "/auth/login", "/auth/token", "/auth/refresh",
			"/api/v1/patches/check", "/api/v1/patches/events", "/api/v1/patches/update-authority",
			"/api/v1/patches/key-challenges", "/api/v1/patches/key-redemptions",
			"/api/v1/admin/server/update/check", "/api/v1/admin/server/update/install",
			"/api/v1/admin/server/update/upload", "/api/v1/admin/server/update/rollback",
			"/api/v1/server/update/local":
			return true
		}
	}
	return false
}
