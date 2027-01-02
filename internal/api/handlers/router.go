package handlers

import (
	_ "embed"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/shorebird-server/internal/api/middleware"
	authpkg "github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
	wire "github.com/shorebird-server/internal/selection/v3"
	"github.com/shorebird-server/internal/storage"
)

//go:embed openapi.yaml
var openAPISpec []byte

// RouterOptions are optional router components.
type RouterOptions struct {
	TrustedProxyIP netip.Addr
	GitHubActions  *authpkg.GitHubActionsVerifier
	V3             *V3Config
	Signing        SigningConfig
	// ServerUpdate adds the administrator self-update API (nil: not mounted).
	ServerUpdate *ServerUpdateHandler
}

// NewRouter creates the HTTP router with all API routes.
func NewRouter(authService *authpkg.Service, database db.Store, store storage.Store, mailer *email.Mailer, baseURL string, patchDelivery PatchDeliveryConfig, signingConfig ...SigningConfig) *chi.Mux {
	var opts RouterOptions
	if len(signingConfig) > 0 {
		opts.Signing = signingConfig[0]
	}
	return NewRouterWithOptions(authService, database, store, mailer, baseURL, patchDelivery, opts)
}

// NewRouterWithOptions creates the HTTP router with all API routes.
func NewRouterWithOptions(authService *authpkg.Service, database db.Store, store storage.Store, mailer *email.Mailer, baseURL string, patchDelivery PatchDeliveryConfig, opts RouterOptions) *chi.Mux {
	r := chi.NewRouter()
	if opts.TrustedProxyIP.IsValid() {
		r.Use(recordClientIP(opts.TrustedProxyIP))
	}
	r.Use(pathOnlyRequestLogger(log.New(os.Stdout, "", log.LstdFlags)))
	r.Use(chimw.Recoverer)

	// CORS
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "Content-Range", "X-Version"},
		ExposedHeaders:   []string{"Link", "Range"},
		AllowCredentials: false,
		MaxAge:           300,
	}))

	v3 := &v3Service{db: database, storage: store, config: opts.V3}
	// Initialize handlers
	signingHandler := &SigningHandler{DB: database}
	if len(opts.Signing.MasterKey) > 0 {
		signingHandler.MasterKey = append([]byte(nil), opts.Signing.MasterKey...)
	}
	authHandler := &AuthHandler{DB: database, AuthService: authService, Mailer: mailer, BaseURL: baseURL, GitHubActions: opts.GitHubActions}
	userHandler := &UserHandler{DB: database, BaseURL: baseURL}
	appHandler := &AppHandler{DB: database}
	channelHandler := &ChannelHandler{DB: database}
	orgHandler := &OrganizationHandler{DB: database}
	releaseHandler := &ReleaseHandler{V3: opts.V3, DB: database, Storage: store, BaseURL: baseURL, Signing: signingHandler}
	patchHandler := &PatchHandler{DB: database, Storage: store, Signing: signingHandler}
	metricsHandler := &MetricsHandler{DB: database}
	crashHandler := &CrashHandler{DB: database, Storage: store}
	deviceHandler := &DeviceHandler{DB: database, BaseURL: baseURL, Storage: store, PatchDelivery: patchDelivery, Signing: signingHandler}
	diagHandler := newDiagnosticsHandler(baseURL)
	adminHandler := &AdminHandler{DB: database}
	storageHandler := NewStorageHandler(store)

	// Auth middleware
	authMw := middleware.AuthMiddlewareWithGitHubActions(authService, database, opts.GitHubActions.Audience())

	if opts.ServerUpdate != nil && opts.ServerUpdate.LocalSecret != "" {
		opts.ServerUpdate.LocalRoutes(r)
	}
	r.Get("/api/v1/schemas/selection-v3.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/schema+json")
		w.Write(wire.WireSchema())
	})
	r.Get("/openapi.yaml", serveOpenAPISpec)
	r.Get("/api/v1/openapi.yaml", serveOpenAPISpec)
	// Short-lived transfer grants are issued only by the authenticated API.
	r.Post("/diagnostics/upload", diagHandler.Upload)
	r.Get("/diagnostics/download", diagHandler.Download)

	// --- Local storage upload/download (used when STORAGE_DRIVER=local) ---
	r.Route("/storage", func(r chi.Router) {
		r.Put("/upload/{scope}/*", storageHandler.Upload)
		r.Post("/upload/{scope}/*", storageHandler.Upload)
		r.Get("/dl/{scope}/*", storageHandler.Download)
	})

	// --- Auth routes ---
	r.Route("/auth", func(r chi.Router) {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cache-Control", "no-store")
				next.ServeHTTP(w, r)
			})
		})
		r.Get("/login", authHandler.LoginPage)
		r.Post("/login", authHandler.LoginPage)
		r.Get("/public-settings", authHandler.PublicSettings)
		r.Post("/token", authHandler.Login)
		r.Post("/register", authHandler.Register)
		r.Post("/verify-email/request", authHandler.RequestVerificationEmail)
		r.Get("/verify-email", authHandler.VerifyEmail)
		r.Post("/email/confirm", authHandler.VerifyEmail)
		r.Post("/password-reset/request", authHandler.RequestPasswordReset)
		r.Get("/password-reset", authHandler.PasswordResetPage)
		r.Post("/password-reset", authHandler.ResetPassword)
		r.Get("/sso/login", authHandler.SSOLogin)
		r.Get("/sso/callback", authHandler.SSOCallback)
		r.Post("/refresh", authHandler.Refresh)
		r.Post("/invitations/accept", authHandler.AcceptInvitation)
		registerIdentityRoutes(r, authHandler, authMw)
		registerMFARoutes(r, authHandler, authMw)
	})

	// --- API v1 routes ---
	r.Route("/api/v1", func(r chi.Router) {
		// Public endpoints (no auth required - called by devices)
		r.Post("/patches/check", v3.deviceRoute(deviceHandler.PatchCheck))
		r.Post("/patches/update-authority", v3.device("authority-request", (*operation).publicAuthority))
		r.Post("/patches/key-challenges", v3.device("challenge-request", (*operation).challenge))
		r.Post("/patches/key-redemptions", v3.device("redemption-request", (*operation).redeem))
		r.Post("/patches/events", deviceHandler.PatchEvents)
		registerBuildTransfers(r, database, store)

		// Authenticated endpoints
		r.Group(func(base chi.Router) {
			base.Use(authMw)
			// New routes default to human credentials. Service permissions are
			// explicit here, with organization checks in the handlers.
			r := base.With(requireHuman)
			read := base.With(allowServiceRoles("viewer", "developer", "appManager"))
			write := base.With(allowServiceRoles("developer", "appManager"))
			manage := base.With(allowServiceRoles("appManager"))
			publish := write.With(requireActiveApp(database))
			registerBuildAssetsRoutes(read, database, store, signingHandler, baseURL)
			registerDirectoryRoutes(r, database)
			registerAdminAccountRoutes(r, adminHandler, authHandler)
			r.With(requireLogin, requireConsoleLogin).Post("/admin/users/{userId}/mfa/reset", authHandler.resetMFA)

			// Users
			r.Get("/plan", userHandler.BillingUnavailable)
			r.Get("/users/me", userHandler.GetCurrentUser)
			r.Patch("/users/me", userHandler.UpdateCurrentUser)
			r.Get("/users/me/notification_preferences", userHandler.GetNotificationPreferences)
			r.Patch("/users/me/notification_preferences", userHandler.UpdateNotificationPreferences)
			r.Post("/users/me/billing/portal", userHandler.BillingUnavailable)
			r.Patch("/users/me/password", authHandler.UpdatePassword)
			console := r.With(requireLogin, requireConsoleLogin)
			console.Post("/users/me/email/begin", authHandler.beginEmailChange)
			console.Post("/users/me/email/finish", authHandler.finishEmailChange)
			r.Post("/users", userHandler.CreateUser)

			// Organizations
			read.Get("/organizations", orgHandler.GetOrganizations)
			r.Post("/organizations", orgHandler.CreateOrganization)
			r.Patch("/organizations/{orgId}", orgHandler.UpdateOrganization)
			read.Get("/organizations/{orgId}/apps", orgHandler.GetOrganizationApps)
			r.Get("/organizations/{orgId}/users", orgHandler.ListOrganizationUsers)
			r.Post("/organizations/{orgId}/users", orgHandler.AddOrganizationUser)

			// Apps
			read.Get("/apps", appHandler.GetApps)
			read.Get("/apps/{appId}", appHandler.GetApp)
			manage.Patch("/apps/{appId}", appHandler.UpdateApp)
			write.Get("/apps/{appId}/signing-key", signingHandler.GetSigningKey)
			manage.Post("/apps", appHandler.CreateApp)
			manage.Delete("/apps/{appId}", appHandler.DeleteApp)
			r.Patch("/apps/{appId}/transfer", appHandler.TransferApp)
			manage.Post("/apps/{appId}/archive", appHandler.ArchiveApp)
			manage.Post("/apps/{appId}/unarchive", appHandler.UnarchiveApp)

			// Crash reports
			manage.Put("/apps/{appId}/crashes/settings", crashHandler.Settings)
			r.Post("/apps/{appId}/crashes", crashHandler.Ingest)
			read.Get("/apps/{appId}/crashes/summary", crashHandler.Summary)
			read.Get("/apps/{appId}/crashes/groups", crashHandler.Groups)
			read.Get("/apps/{appId}/crashes/groups/{groupId}", crashHandler.Group)

			// Metrics
			read.Get("/apps/{appId}/metrics/active-hours", metricsHandler.GetActiveHours)
			read.Get("/apps/{appId}/metrics/unique-users", metricsHandler.GetUniqueUsers)
			read.Get("/apps/{appId}/metrics/version-distribution", metricsHandler.GetVersionDistribution)
			read.Get("/apps/{appId}/metrics/patch-adoption", metricsHandler.GetPatchAdoption)

			// Channels
			read.Get("/apps/{appId}/channels", channelHandler.GetChannels)
			write.Post("/apps/{appId}/channels", channelHandler.CreateChannel)

			// Releases
			read.Get("/apps/{appId}/releases", releaseHandler.GetReleases)
			read.Get("/apps/{appId}/releases/{releaseId}", releaseHandler.GetRelease)
			read.Get("/apps/{appId}/releases/{releaseId}/production", appHandler.GetReleaseProduction)
			write.Put("/apps/{appId}/releases/{releaseId}/production/{platform}", appHandler.SetReleasePlatformProduction)
			publish.Post("/apps/{appId}/releases", releaseHandler.CreateRelease)
			write.Put("/apps/{appId}/releases/{releaseId}/update-authority", v3.editor("authority-put", (*operation).putAuthority))
			read.Get("/apps/{appId}/releases/{releaseId}/update-authority", v3.editor("authority-get", (*operation).editorAuthority))
			publish.Post("/apps/{appId}/releases/{releaseId}/patches", v3.editor("reserve-request", (*operation).reserve))
			publish.Post("/apps/{appId}/releases/{releaseId}/patches/{patchId}/promote", v3.editor("patch-eligibility-request", (*operation).eligibility))
			publish.Post("/apps/{appId}/patches/{patchId}/artifacts/{artifactId}/finalize", v3.editor("artifact-finalize-request", (*operation).finalize))
			write.Put("/apps/{appId}/releases/{releaseId}/installation-bindings/{clientIdHash}", v3.editor("binding-request", (*operation).putBinding))
			write.Patch("/apps/{appId}/releases/{releaseId}", v3.releaseRoute("activation-request", (*operation).activate, releaseHandler.UpdateRelease))
			write.Delete("/apps/{appId}/releases/{releaseId}", releaseHandler.DeleteRelease)

			write.Put("/apps/{appId}/releases/{releaseId}/selection-scopes/{platform}/{arch}", releaseHandler.PutSelectionScope)
			read.Get("/apps/{appId}/releases/{releaseId}/selection-scopes", releaseHandler.GetSelectionScopes)
			write.Put("/apps/{appId}/releases/{releaseId}/variants/{variantId}", v3.releaseRoute("mapping-request", (*operation).mapping, releaseHandler.PutVariant))
			write.Post("/apps/{appId}/releases/{releaseId}/selections", v3.releaseRoute("assignment-request", (*operation).assign, releaseHandler.AssignSelection))
			// Release artifacts
			publish.Post("/apps/{appId}/releases/{releaseId}/artifacts", releaseHandler.CreateReleaseArtifact)
			read.Get("/apps/{appId}/releases/{releaseId}/artifacts", releaseHandler.GetReleaseArtifacts)

			// Patch groups
			read.Get("/apps/{appId}/patch-groups", releaseHandler.GetPatchGroups)
			read.Get("/apps/{appId}/patch-groups/{groupName}", releaseHandler.GetPatchGroup)
			write.Post("/apps/{appId}/patch-groups/{groupName}/releases", releaseHandler.AddPatchGroupReleases)
			write.Delete("/apps/{appId}/patch-groups/{groupName}/releases/{releaseId}", releaseHandler.RemovePatchGroupRelease)
			publish.Post("/apps/{appId}/patch-groups/{groupName}/promote", releaseHandler.PromotePatchGroup)
			publish.Put("/apps/{appId}/patch-groups/{groupName}/rollout", releaseHandler.SetPatchGroupRollout)
			write.Post("/apps/{appId}/patch-groups/{groupName}/rollback", releaseHandler.RollbackPatchGroup)
			write.Post("/apps/{appId}/patch-groups/{groupName}/rollforward", releaseHandler.RollforwardPatchGroup)

			// Patches
			publish.Post("/apps/{appId}/patches", patchHandler.CreatePatch)
			write.Patch("/apps/{appId}/patches/{patchId}", patchHandler.UpdatePatch)
			write.Patch("/apps/{appId}/releases/{releaseId}/patches/{patchId}", patchHandler.UpdatePatch)
			publish.Put("/apps/{appId}/releases/{releaseId}/patches/{patchId}/rollout", patchHandler.SetPatchRollout)

			// Patch artifacts
			publish.Post("/apps/{appId}/patches/{patchId}/artifacts", v3.releaseRoute("artifact-create-request", (*operation).createArtifact, patchHandler.CreatePatchArtifact))

			// Patch listing and promotion
			read.Get("/apps/{appId}/releases/{releaseId}/patches", patchHandler.GetPatches)
			publish.Post("/apps/{appId}/patches/promote", patchHandler.PromotePatch)

			// Rollback
			write.Post("/apps/{appId}/releases/{releaseId}/patches/{patchId}/rollback", v3.releaseRoute("patch-eligibility-request", (*operation).eligibility, patchHandler.RollbackPatch))
			write.Post("/apps/{appId}/releases/{releaseId}/patches/{patchId}/rollforward", v3.releaseRoute("patch-eligibility-request", (*operation).eligibility, patchHandler.RollforwardPatch))
			r.Post("/apps/{appId}/patches/rollback", deviceHandler.RollbackPatch)

			// Diagnostics
			r.Get("/diagnostics/gcp_upload", diagHandler.GCPUploadSpeedTest)
			r.Get("/diagnostics/gcp_download", diagHandler.GCPDownloadSpeedTest)

			// Admin: user listing
			r.Get("/admin/users", adminHandler.ListUsers)
			r.Get("/admin/settings", adminHandler.GetSettings)
			r.Put("/admin/settings", adminHandler.UpdateSettings)

			// Admin: targeted device patching
			r.Post("/admin/patches/{patchId}/target-devices", adminHandler.AddTargetDevice)
			r.Delete("/admin/patches/{patchId}/target-devices/{clientId}", adminHandler.RemoveTargetDevice)
			r.Get("/admin/patches/{patchId}/target-devices", adminHandler.GetTargetDevices)
			r.Get("/admin/apps/{appId}/events", adminHandler.GetPatchEvents)

			// Admin: server self-update (global administrators only)
			if opts.ServerUpdate != nil {
				opts.ServerUpdate.Routes(r)
			}
		})
	})

	// --- Static files: Web UI ---
	webDir := findWebDir()
	if webDir != "" {
		fileServer := http.FileServer(http.Dir(webDir))
		assets := http.StripPrefix("/web/", fileServer)
		r.HandleFunc("/web/*", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-cache")
			assets.ServeHTTP(w, r)
		})

		index := func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, filepath.Join(webDir, "index.html"))
		}
		r.Get("/", index)
		r.Get("/dashboard", index)
		r.Get("/account", index)
		r.Get("/account/api-keys", index)
		r.Get("/orgs/{orgId}/settings/service-accounts/{serviceAccountId}", index)
	}

	// Health check
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		backend := map[string]string{
			"storage":  "local",
			"database": "sqlite",
		}
		if _, ok := store.(interface{ BackendName() string }); ok {
			backend["storage"] = store.BackendName()
		}
		// Determine DB backend from the store interface
		switch database.(type) {
		case interface{ DriverName() string }:
			// If PgStore has DriverName method
			backend["database"] = "postgres"
		default:
			backend["database"] = "sqlite"
		}
		w.Write([]byte(`{"status":"ok","backend":{"storage":"` + backend["storage"] + `","database":"` + backend["database"] + `"}}`))
	})

	return r
}

func serveOpenAPISpec(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openAPISpec)
}

// findWebDir locates the web/ directory. It searches relative to the
// binary and from common workspace paths so that the dashboard works
// in local development as well as in the Docker image.
func findWebDir() string {
	candidates := []string{
		"web",
		"../../web",
		filepath.Join("..", "web"),
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "web"))
	}
	// Also check relative to the executable
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "web"))
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			return p
		}
	}
	return ""
}
