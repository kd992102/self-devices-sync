package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"obsidian-sync-server/internal/api"
	"obsidian-sync-server/internal/blobstore"
	"obsidian-sync-server/internal/cfauth"
	"obsidian-sync-server/internal/gitmirror"
	"obsidian-sync-server/internal/metastore"
	"obsidian-sync-server/internal/syncsvc"
)

// serverVersion can be overridden at build time via:
//   go build -ldflags "-X main.serverVersion=0.4.0"
var serverVersion = "0.4.0"

const minAuthTokenLen = 24

var insecurePlaceholderTokens = map[string]bool{
	"change-me-to-a-strong-random-token": true,
	"changeme":                           true,
	"change-me":                          true,
	"secret":                             true,
	"password":                           true,
	"token":                              true,
}

func validateAuthConfig(cfg Config) error {
	tok := strings.TrimSpace(cfg.AuthToken)
	if tok != "" {
		if insecurePlaceholderTokens[strings.ToLower(tok)] {
			return fmt.Errorf("SYNC_AUTH_TOKEN is set to a known insecure placeholder value; generate a strong token with: openssl rand -hex 32")
		}
		if len(tok) < minAuthTokenLen {
			return fmt.Errorf("SYNC_AUTH_TOKEN must be at least %d characters long (got %d); generate one with: openssl rand -hex 32", minAuthTokenLen, len(tok))
		}
	}
	if cfg.AuthMode != api.AuthModeCloudflareAccess && tok == "" {
		return fmt.Errorf("SYNC_AUTH_TOKEN is required when AUTH_MODE=%q; generate one with: openssl rand -hex 32", cfg.AuthMode)
	}
	return nil
}

type Config struct {
	ListenAddr                 string
	DataDir                    string
	AuthMode                   string
	AuthToken                  string
	TrustProxyHeaders          bool
	CFTeamDomain               string
	CFAccessAud                string
	AdminEmails                []string
	AllowedEmails              []string
	MigrateDefaultOwnerEmail   string
	RequireE2EE                bool
	DefaultUserQuotaBytes      int64
	MaxBlobBytes               int64
	GitMirrorEnabled           bool
	GitMirrorRemote            string
	GitMirrorBranchMode        string
	PluginDistDir              string
	DisconnectedRetentionDays  int
	RevokedDeviceRetentionDays int
}

func parseCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseBoolEnv(key string, def bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if raw == "" {
		return def
	}
	return raw == "true" || raw == "1" || raw == "yes"
}

func loadConfig() Config {
	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = ":8080"
	}
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "/data"
	}
	authMode := strings.ToLower(strings.TrimSpace(os.Getenv("AUTH_MODE")))
	if authMode == "" {
		authMode = api.AuthModeToken
	}

	maxBlobBytes := int64(50 * 1024 * 1024)
	if raw := os.Getenv("MAX_BLOB_BYTES"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			maxBlobBytes = v
		}
	}

	defaultQuotaBytes := metastore.DefaultQuotaBytes
	if raw := strings.TrimSpace(os.Getenv("DEFAULT_USER_QUOTA_MB")); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			defaultQuotaBytes = v * 1024 * 1024
		}
	}

	pluginDistDir := strings.TrimSpace(os.Getenv("PLUGIN_DIST_DIR"))
	if pluginDistDir == "" {
		pluginDistDir = "/app/plugin-dist"
	}
	retentionDays := 30
	if raw := strings.TrimSpace(os.Getenv("DISCONNECTED_RETENTION_DAYS")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 1 {
			retentionDays = v
		}
	}
	revokedDeviceDays := 3
	if raw := strings.TrimSpace(os.Getenv("REVOKED_DEVICE_RETENTION_DAYS")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 1 {
			revokedDeviceDays = v
		}
	}

	return Config{
		ListenAddr:                 listenAddr,
		DataDir:                    dataDir,
		AuthMode:                   authMode,
		AuthToken:                  strings.TrimSpace(os.Getenv("SYNC_AUTH_TOKEN")),
		TrustProxyHeaders:          parseBoolEnv("TRUST_PROXY_HEADERS", false),
		CFTeamDomain:               strings.TrimSpace(os.Getenv("CF_TEAM_DOMAIN")),
		CFAccessAud:                strings.TrimSpace(os.Getenv("CF_ACCESS_AUD")),
		AdminEmails:                parseCSV(os.Getenv("ADMIN_EMAILS")),
		AllowedEmails:              parseCSV(os.Getenv("ALLOWED_EMAILS")),
		MigrateDefaultOwnerEmail:   strings.TrimSpace(os.Getenv("MIGRATE_DEFAULT_OWNER_EMAIL")),
		RequireE2EE:                parseBoolEnv("REQUIRE_E2EE", false),
		DefaultUserQuotaBytes:      defaultQuotaBytes,
		MaxBlobBytes:               maxBlobBytes,
		GitMirrorEnabled:           parseBoolEnv("GIT_MIRROR_ENABLED", true),
		GitMirrorRemote:            strings.TrimSpace(os.Getenv("GIT_MIRROR_REMOTE")),
		GitMirrorBranchMode:        strings.TrimSpace(os.Getenv("GIT_MIRROR_BRANCH_MODE")),
		PluginDistDir:              pluginDistDir,
		DisconnectedRetentionDays:  retentionDays,
		RevokedDeviceRetentionDays: revokedDeviceDays,
	}
}

func main() {
	cfg := loadConfig()
	if err := validateAuthConfig(cfg); err != nil {
		log.Fatalf("invalid auth configuration: %v", err)
	}

	blobs, err := blobstore.New(filepath.Join(cfg.DataDir, "blobs"), cfg.MaxBlobBytes)
	if err != nil {
		log.Fatalf("init blobstore: %v", err)
	}

	meta, err := metastore.Open(filepath.Join(cfg.DataDir, "sync.db"))
	if err != nil {
		log.Fatalf("init metastore: %v", err)
	}
	defer func() {
		if err := meta.Close(); err != nil {
			log.Printf("close metastore: %v", err)
		}
	}()

	var hook syncsvc.PostCommitHook
	var mirror *gitmirror.Mirror
	if cfg.GitMirrorEnabled {
		m, err := gitmirror.New(gitmirror.Config{
			RootDir:    filepath.Join(cfg.DataDir, "git-mirror"),
			RemoteURL:  cfg.GitMirrorRemote,
			BranchMode: cfg.GitMirrorBranchMode,
		}, blobs)
		if err != nil {
			log.Printf("warning: gitmirror disabled (%v)", err)
			cfg.GitMirrorEnabled = false
		} else {
			mirror = m
			hook = m
			defer mirror.Close()
		}
	}

	svc := syncsvc.New(blobs, meta, hook)
	svc.SetRequireE2EE(cfg.RequireE2EE)
	svc.SetDefaultQuotaBytes(cfg.DefaultUserQuotaBytes)

	bootCtx := context.Background()
	if cfg.MigrateDefaultOwnerEmail != "" {
		if err := svc.MigrateDefaultOwnerEmail(bootCtx, cfg.MigrateDefaultOwnerEmail); err != nil {
			log.Fatalf("migrate default owner email: %v", err)
		}
		log.Printf("[bootstrap] ensured legacy default owner is bound to %s", cfg.MigrateDefaultOwnerEmail)
	}
	if len(cfg.AdminEmails) > 0 {
		if err := svc.EnsureSeededUsers(bootCtx, cfg.AdminEmails, "admin"); err != nil {
			log.Fatalf("seed ADMIN_EMAILS: %v", err)
		}
	}
	if len(cfg.AllowedEmails) > 0 {
		if err := svc.EnsureSeededUsers(bootCtx, cfg.AllowedEmails, "member"); err != nil {
			log.Fatalf("seed ALLOWED_EMAILS: %v", err)
		}
	}

	var cfVer api.CFVerifier
	if cfg.AuthMode == api.AuthModeCloudflareAccess {
		v, err := cfauth.NewVerifier(cfg.CFTeamDomain, cfg.CFAccessAud)
		if err != nil {
			log.Fatalf("init cloudflare access verifier: %v", err)
		}
		cfVer = v
	}

	retention := time.Duration(cfg.DisconnectedRetentionDays) * 24 * time.Hour
	revokedRetention := time.Duration(cfg.RevokedDeviceRetentionDays) * 24 * time.Hour
	var pushStatusFn func() any
	if mirror != nil {
		pushStatusFn = func() any { return mirror.PushStatuses() }
	}
	httpSrv := api.NewWithOptions(serverVersion, cfg.AuthToken, cfg.GitMirrorEnabled, cfg.DataDir, cfg.PluginDistDir, retention, svc, api.Options{
		AuthMode:          cfg.AuthMode,
		CFVerifier:        cfVer,
		RevokedRetention:  revokedRetention,
		TrustProxyHeaders: cfg.TrustProxyHeaders,
		GitPushStatuses:   pushStatusFn,
	})

	// Background scheduler: purges expired disconnected vaults (30d) & revoked device records (3d)
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	go func() {
		runPurge := func() {
			now := time.Now()
			if n, err := svc.PurgeExpiredDisconnectedVaults(bgCtx, now); err != nil {
				log.Printf("[retention] expired vault purge error: %v", err)
			} else if n > 0 {
				log.Printf("[retention] purged %d expired disconnected vault archive(s)", n)
			}
			if n, err := svc.PurgeExpiredRevokedDevices(bgCtx, now, revokedRetention); err != nil {
				log.Printf("[retention] expired revoked device purge error: %v", err)
			} else if n > 0 {
				log.Printf("[retention] purged %d expired revoked device record(s)", n)
			}
		}
		runPurge()
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				runPurge()
			}
		}
	}()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           httpSrv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	// Shutdown waits for active requests, so end the long polls instead of sitting them out.
	srv.RegisterOnShutdown(svc.StopWaiting)

	go func() {
		log.Printf("self-devices-sync-server v%s listening on %s (auth_mode=%s, require_e2ee=%v, data_dir=%s, git_mirror=%v)",
			serverVersion, cfg.ListenAddr, cfg.AuthMode, cfg.RequireE2EE, cfg.DataDir, cfg.GitMirrorEnabled)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	log.Println("shutting down server...")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("graceful shutdown error: %v", err)
	}
}
