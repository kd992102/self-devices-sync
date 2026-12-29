package main

import (
	"context"
	"errors"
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
	"obsidian-sync-server/internal/gitmirror"
	"obsidian-sync-server/internal/metastore"
	"obsidian-sync-server/internal/syncsvc"
)

const serverVersion = "0.3.2"

type Config struct {
	ListenAddr                string
	DataDir                   string
	AuthToken                 string
	MaxBlobBytes              int64
	GitMirrorEnabled          bool
	GitMirrorRemote           string
	PluginDistDir             string
	DisconnectedRetentionDays int
	RevokedDeviceRetentionDays int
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
	maxBlobBytes := int64(50 * 1024 * 1024)
	if raw := os.Getenv("MAX_BLOB_BYTES"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			maxBlobBytes = v
		}
	}
	gitMirrorEnabled := true
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("GIT_MIRROR_ENABLED"))); raw == "false" || raw == "0" || raw == "no" {
		gitMirrorEnabled = false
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
		AuthToken:                  os.Getenv("SYNC_AUTH_TOKEN"),
		MaxBlobBytes:               maxBlobBytes,
		GitMirrorEnabled:           gitMirrorEnabled,
		GitMirrorRemote:            strings.TrimSpace(os.Getenv("GIT_MIRROR_REMOTE")),
		PluginDistDir:              pluginDistDir,
		DisconnectedRetentionDays:  retentionDays,
		RevokedDeviceRetentionDays: revokedDeviceDays,
	}
}

func main() {
	cfg := loadConfig()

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
			RootDir:   filepath.Join(cfg.DataDir, "git-mirror"),
			RemoteURL: cfg.GitMirrorRemote,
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

	retention := time.Duration(cfg.DisconnectedRetentionDays) * 24 * time.Hour
	revokedRetention := time.Duration(cfg.RevokedDeviceRetentionDays) * 24 * time.Hour
	svc := syncsvc.New(blobs, meta, hook)
	httpSrv := api.New(serverVersion, cfg.AuthToken, cfg.GitMirrorEnabled, cfg.DataDir, cfg.PluginDistDir, retention, svc)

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
	}

	go func() {
		log.Printf("obsidian-sync-server v%s listening on %s (data_dir=%s, git_mirror=%v)",
			serverVersion, cfg.ListenAddr, cfg.DataDir, cfg.GitMirrorEnabled)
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
