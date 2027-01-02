package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shorebird-server/internal/api/handlers"
	"github.com/shorebird-server/internal/artifactgateway"
	"github.com/shorebird-server/internal/auth"
	"github.com/shorebird-server/internal/config"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/email"
	"github.com/shorebird-server/internal/storage"
	"github.com/shorebird-server/internal/updater"
	"github.com/shorebird-server/internal/version"
)

func main() { os.Exit(run()) }

func run() int {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		// Exits before reading configuration: the updater probes staged
		// images with it.
		fmt.Println(version.Current())
		return 0
	}
	cfg := config.Load()
	su := resolveSelfUpdate(cfg)
	if su.plan.Mode == updater.ModeActive && !updater.IsSupervised() {
		return runSupervisor(cfg, su)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runChild(ctx, cfg, su)
}

// coreEnv is what the core needs from the process.
type coreEnv struct {
	cfg        *config.Config
	su         selfUpdate
	service    *updater.Service
	auditor    updater.Auditor
	restart    chan struct{}
	supervised bool
	onReady    func()
}

// runCore starts the core services and serves them until shutdown. A startup
// condition that keeps the core from running is returned as a failure; the
// caller then decides between exiting and maintenance.
func runCore(ctx context.Context, env *coreEnv) (exitCode int, fail *startupFailure) {
	cfg := env.cfg
	var trustedProxyIP netip.Addr
	if cfg.Server.TrustedProxyIP != "" {
		addr, err := netip.ParseAddr(cfg.Server.TrustedProxyIP)
		if err != nil || addr.Zone() != "" || addr.Unmap().IsUnspecified() {
			return 0, operatorFailure("TRUSTED_PROXY_IP_INVALID", "config", "Set SERVER_TRUSTED_PROXY_IP to one specific proxy IP address or leave it empty", nil)
		}
		trustedProxyIP = addr.Unmap()
	}
	var actions *auth.GitHubActionsVerifier
	if cfg.Auth.GitHubActionsOIDCEnabled {
		var err error
		actions, err = auth.NewGitHubActionsVerifier(cfg.Server.BaseURL, nil)
		if err != nil {
			return 0, operatorFailure("GITHUB_ACTIONS_OIDC_INVALID", "config", "Set SERVER_BASE_URL to the public HTTPS origin or disable GITHUB_ACTIONS_OIDC_ENABLED", nil)
		}
	}
	var signingMasterKey []byte
	if cfg.Signing.MasterKey != "" {
		var err error
		signingMasterKey, err = base64.StdEncoding.DecodeString(cfg.Signing.MasterKey)
		if err != nil || len(signingMasterKey) != 32 {
			return 0, operatorFailure("SIGNING_KEY_INVALID", "config", "Set PATCH_SIGNING_MASTER_KEY to base64-encoded 32 random bytes and restart the service", nil)
		}
	}

	var smtpKey []byte
	if cfg.Email.MasterKey != "" {
		var err error
		smtpKey, err = base64.StdEncoding.DecodeString(cfg.Email.MasterKey)
		if err != nil || len(smtpKey) != 32 || bytes.Equal(smtpKey, signingMasterKey) ||
			cfg.Email.MasterKey == cfg.Auth.JWTSecret || string(smtpKey) == cfg.Auth.JWTSecret {
			return 0, operatorFailure("SMTP_KEY_INVALID", "config", "Set SMTP_MASTER_KEY to an independent base64-encoded 32-byte random key", nil)
		}
	}
	var smtpRoots *x509.CertPool
	if cfg.Email.CAFile != "" {
		pem, err := os.ReadFile(cfg.Email.CAFile)
		smtpRoots = x509.NewCertPool()
		if err != nil || !smtpRoots.AppendCertsFromPEM(pem) {
			return 0, operatorFailure("SMTP_CA_INVALID", "config", "Set SMTP_CA_FILE to a readable PEM certificate bundle", nil)
		}
	}

	// --- Database ---
	var dsn string
	switch cfg.DB.Driver {
	case "postgres", "postgresql", "pg":
		dsn = cfg.DB.URL
	default:
		dsn = cfg.DB.Path
	}
	database, err := db.NewStore(ctx, cfg.DB.Driver, dsn)
	if err != nil {
		return 0, transientFailure("DATABASE_UNAVAILABLE", "database", "Start the database or fix DB_DRIVER/DATABASE_URL/DB_PATH", err)
	}
	defer database.Close()
	if migrator, ok := database.(interface {
		Migrate(context.Context) (db.MigrationResult, error)
	}); ok {
		if !cfg.DB.AutoMigrate {
			log.Print("Database: automatic PostgreSQL migrations are off (DB_AUTO_MIGRATE); apply internal/db/migrations yourself")
		} else if result, err := migrator.Migrate(ctx); err != nil {
			return 0, transientFailure("DATABASE_INIT_FAILED", "database", "Fix the PostgreSQL schema migration (see the error), or set DB_AUTO_MIGRATE=off and apply internal/db/migrations with goose", err)
		} else if len(result.Applied) > 0 {
			log.Printf("Database: applied PostgreSQL migrations %v (schema version %d)", result.Applied, result.Current)
		}
	}
	if cfg.DB.Driver == "sqlite" || cfg.DB.Driver == "" {
		log.Printf("Database: sqlite (%s)", cfg.DB.Path)
	} else {
		log.Printf("Database: %s", cfg.DB.Driver)
	}

	adminHash, err := auth.HashPassword(cfg.Admin.Password)
	if err != nil {
		return 0, operatorFailure("ADMIN_BOOTSTRAP_FAILED", "database", "Fix DEFAULT_ADMIN_PASSWORD and restart the service", err)
	}
	createdAdmin, err := database.EnsureDefaultAdmin(ctx, cfg.Admin.Email, cfg.Admin.Name, adminHash)
	if err != nil {
		return 0, transientFailure("DATABASE_INIT_FAILED", "database", "Check the database (permissions, disk space, migrations) or upload a fixed signed update", err)
	}
	if createdAdmin {
		log.Printf("Created default admin account %s with default password; password change required at first login", cfg.Admin.Email)
	}

	// --- Auth ---
	authService := auth.NewService(cfg.Auth.JWTSecret, cfg.Auth.TokenDuration)
	mailer := email.NewManagedMailer(email.Config{
		Host:     cfg.Email.Host,
		Port:     cfg.Email.Port,
		Username: cfg.Email.Username,
		Password: cfg.Email.Password,
		From:     cfg.Email.From,
		TLSMode:  cfg.Email.TLSMode,
		RootCAs:  smtpRoots,
	}, database, smtpKey)

	// --- Storage ---
	store, err := storage.NewStore(storage.Config{
		Type:            cfg.Storage.Driver,
		LocalDir:        cfg.Storage.LocalDir,
		ServerBaseURL:   cfg.Server.BaseURL,
		UploadSecret:    cfg.Auth.JWTSecret,
		S3Endpoint:      cfg.Storage.S3Endpoint,
		S3AccessKey:     cfg.Storage.S3AccessKey,
		S3SecretKey:     cfg.Storage.S3SecretKey,
		S3UseSSL:        cfg.Storage.S3UseSSL,
		S3ReleaseBucket: cfg.Storage.S3ReleaseBucket,
		S3PatchBucket:   cfg.Storage.S3PatchBucket,
	})
	if err != nil {
		return 0, transientFailure("STORAGE_UNAVAILABLE", "storage", "Start the object store or fix STORAGE_DRIVER/STORAGE_* settings", err)
	}
	log.Printf("Storage: %s", store.BackendName())

	// --- Local upload (root-only, docs/SELF_UPDATE.md "Local upload") ---
	var localSecret string
	if env.service.Active() {
		secret, remove, err := createLocalSecret(env.su.localSecretPath())
		if err != nil {
			log.Printf("Self-update: local upload unavailable (%v)", err)
		} else {
			localSecret = secret
			defer remove()
		}
	}

	// --- Router ---
	v3Config, err := handlers.LoadV3Config(os.Getenv("SHOREBIRD_SELECTION_V3_CONFIG"))
	if err != nil {
		return 0, operatorFailure("SELECTION_CONFIG_INVALID", "config", "Check SHOREBIRD_SELECTION_V3_CONFIG and its file permissions", err)
	}
	router := handlers.NewRouterWithOptions(authService, database, store, mailer, cfg.Server.BaseURL, handlers.PatchDeliveryConfig{
		EncryptionMode:        cfg.PatchDelivery.EncryptionMode,
		AESSecret:             []byte(cfg.PatchDelivery.AESSecret),
		CacheEncryptedPatches: cfg.PatchDelivery.CacheEncryptedPatches,
	}, handlers.RouterOptions{
		TrustedProxyIP: trustedProxyIP,
		GitHubActions:  actions,
		V3:             v3Config,
		Signing:        handlers.SigningConfig{MasterKey: signingMasterKey},
		ServerUpdate:   &handlers.ServerUpdateHandler{DB: database, Service: env.service, Auditor: env.auditor, LocalSecret: localSecret},
	})

	handler, err := artifactgateway.Wrap(router, os.Getenv("SHOREBIRD_ARTIFACTS_DIR"), os.Getenv("ARTIFACT_PROXY_UPSTREAM"))
	if err != nil {
		return 0, operatorFailure("ARTIFACT_CONFIG_INVALID", "config", "Fix SHOREBIRD_ARTIFACTS_DIR/ARTIFACT_PROXY_UPSTREAM and restart the service", err)
	}

	// --- HTTP Server ---
	addr := fmt.Sprintf("%s:%s", cfg.Server.Host, cfg.Server.Port)
	srv := &http.Server{
		Addr:         addr,
		Handler:      env.guardTrialWrites(handler),
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  60 * time.Second,
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return 0, transientFailure("LISTEN_FAILED", "listen", "Stop the process holding the port or fix SERVER_HOST/SERVER_PORT", err)
	}
	scheme := "http"
	if cert, key := os.Getenv("SERVER_TLS_CERT_FILE"), os.Getenv("SERVER_TLS_KEY_FILE"); cert != "" || key != "" {
		pair, e := tls.LoadX509KeyPair(cert, key)
		if e != nil {
			listener.Close()
			return 0, operatorFailure("TLS_CONFIG_INVALID", "config", "Check the configured TLS certificate and private key", errors.New("invalid TLS configuration"))
		}
		scheme = "https"
		listener = tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}})
	}
	serverFailed := make(chan struct{}, 1)
	go func() {
		log.Printf("Shorebird server %s starting on %s", version.Current(), addr)
		log.Printf("  Dashboard: %s://%s", scheme, addr)
		log.Printf("  API:       %s://%s/api/v1", scheme, addr)
		log.Printf("  Auth:      %s://%s/auth", scheme, addr)
		log.Printf("  Storage:   %s", store.BackendName())
		log.Printf("  Database:  %s", cfg.DB.Driver)
		log.Printf("  Self-update: %s", describeMode(env.service.Status()))
		if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP server stopped: %v", err)
			select {
			case serverFailed <- struct{}{}:
			default:
			}
		}
	}()

	stopping := make(chan struct{}, 1)
	ready := make(chan struct{})
	heartbeatCtx, heartbeatCancel := context.WithCancel(context.Background())
	defer heartbeatCancel()
	if env.supervised {
		healthURL := scheme + "://" + loopbackAddr(listener.Addr()) + "/health"
		client, err := healthClient(scheme, cfg.Server.BaseURL)
		if err != nil {
			srv.Close()
			return 0, operatorFailure("TLS_CONFIG_INVALID", "config", "Set SERVER_BASE_URL to the public HTTPS origin", err)
		}
		probe := func(ctx context.Context) error { return probeHealth(ctx, client, healthURL, database) }
		go updater.Heartbeat(heartbeatCtx, probe, version.Current(), func() {
			select {
			case stopping <- struct{}{}:
			default:
			}
		}, func() { close(ready) })
	} else {
		close(ready)
	}

	// Never replace another binary before this image acknowledged a healthy start.
	waiting := true
	for waiting {
		select {
		case <-ready:
			if env.onReady != nil {
				env.onReady()
			}
			env.service.Start()
			ready = nil
			continue
		case <-ctx.Done():
		case <-stopping:
		case <-serverFailed:
			exitCode = 1
		case <-env.restart:
			log.Print("Self-update: restarting into the new image")
			exitCode = updater.UpdateExitCode
		}
		waiting = false
	}
	heartbeatCancel()
	env.service.Close()

	log.Println("Shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("Shutdown error: %v", err)
		_ = srv.Close()
	}
	log.Println("Server stopped")
	return exitCode, nil
}

func loopbackAddr(addr net.Addr) string {
	host, port, _ := net.SplitHostPort(addr.String())
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return net.JoinHostPort(host, port)
}

func healthClient(scheme, publicURL string) (*http.Client, error) {
	transport := &http.Transport{DisableKeepAlives: true}
	if scheme == "https" {
		public, err := url.Parse(publicURL)
		if err != nil || public.Scheme != "https" || public.Hostname() == "" {
			return nil, errors.New("invalid public HTTPS origin")
		}
		// The socket stays on the bound listener. Verify the certificate using
		// the hostname that clients use to reach that listener.
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: public.Hostname()}
	}
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// probeHealth is the supervisor heartbeat: the HTTP health route answers and
// the database responds.
func probeHealth(ctx context.Context, client *http.Client, url string, database db.Store) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health status %d", resp.StatusCode)
	}
	if pinger, ok := database.(interface{ Ping(context.Context) error }); ok {
		return pinger.Ping(ctx)
	}
	return nil
}

func describeMode(status updater.Status) string {
	switch status.Mode {
	case updater.ModeManagedExternally:
		return "managed externally (" + status.ManagedBy + "); update the image instead"
	case updater.ModeUnavailable, updater.ModeDisabled:
		return status.Mode + " (" + status.UnavailableReason + ")"
	}
	return fmt.Sprintf("active, channel %s, automatic %t", status.Channel, status.AutoUpdate)
}
