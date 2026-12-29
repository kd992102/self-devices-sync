package api

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"obsidian-sync-server/internal/blobstore"
	"obsidian-sync-server/internal/metastore"
	"obsidian-sync-server/internal/pairing"
	"obsidian-sync-server/internal/syncsvc"
	"obsidian-sync-server/internal/webui"
)

type Server struct {
	version          string
	authToken        string
	gitMirrorEnabled bool
	dataDir          string
	pluginDistDir    string
	retention        time.Duration
	revokedRetention time.Duration
	svc              *syncsvc.Service
	pairing          *pairing.Manager
	authLimiter      *authFailureLimiter
	pairLimiter      *authFailureLimiter
}

func New(version, authToken string, gitMirrorEnabled bool, dataDir, pluginDistDir string, retention time.Duration, svc *syncsvc.Service) *Server {
	if retention <= 0 {
		retention = 30 * 24 * time.Hour
	}
	return &Server{
		version:          version,
		authToken:        authToken,
		gitMirrorEnabled: gitMirrorEnabled,
		dataDir:          dataDir,
		pluginDistDir:    pluginDistDir,
		retention:        retention,
		revokedRetention: 3 * 24 * time.Hour,
		svc:              svc,
		pairing:          pairing.NewManager(),
		authLimiter:      newAuthFailureLimiter(20, 5*time.Minute),
		pairLimiter:      newAuthFailureLimiter(5, 10*time.Minute),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("POST /api/pair/claim", s.handleClaimPairingCode)

	// Device-or-Admin authenticated Sync API
	deviceMux := http.NewServeMux()
	deviceMux.HandleFunc("GET /api/ping", s.handlePing)
	deviceMux.HandleFunc("GET /api/vaults", s.handleListVaults)
	deviceMux.HandleFunc("POST /api/vaults", s.handleRegisterVault)
	deviceMux.HandleFunc("DELETE /api/vaults/{vault}", s.handleDisconnectVault)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/manifest", s.handleGetManifest)
	deviceMux.HandleFunc("POST /api/vaults/{vault}/blobs/missing", s.handleMissingBlobs)
	deviceMux.HandleFunc("PUT /api/vaults/{vault}/blobs/{hash}", s.handlePutBlob)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/blobs/{hash}", s.handleGetBlob)
	deviceMux.HandleFunc("POST /api/vaults/{vault}/commit", s.handleCommit)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/revisions", s.handleListRevisions)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/revisions/{rev}", s.handleGetRevision)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/history", s.handleFileHistory)

	// Admin-only management API (strictly requires master SYNC_AUTH_TOKEN)
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("POST /api/admin/pairing-codes", s.handleCreatePairingCode)
	adminMux.HandleFunc("GET /api/admin/devices", s.handleListDevices)
	adminMux.HandleFunc("DELETE /api/admin/devices/{id}", s.handleRevokeDevice)
	adminMux.HandleFunc("GET /api/admin/vaults", s.handleAdminListVaults)
	adminMux.HandleFunc("POST /api/admin/vaults/{vault}/disconnect", s.handleDisconnectVault)
	adminMux.HandleFunc("DELETE /api/admin/vaults/{vault}/purge", s.handlePurgeVault)
	adminMux.HandleFunc("GET /api/admin/storage", s.handleAdminStorage)
	adminMux.HandleFunc("POST /api/admin/gc", s.handleAdminGC)

	mux.Handle("/api/admin/", s.adminAuthMiddleware(adminMux))
	mux.Handle("/api/", s.deviceOrAdminAuthMiddleware(deviceMux))
	mux.Handle("/", webui.Handler(s.pluginDistDir))

	return s.loggingMiddleware(mux)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.URL.Path != "/healthz" {
			log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
		}
	})
}

func (s *Server) extractBearer(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return "", false
	}
	return strings.TrimPrefix(header, prefix), true
}

func (s *Server) isMasterToken(provided string) bool {
	return s.authToken != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(s.authToken)) == 1
}

func (s *Server) deviceOrAdminAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.authToken == "" {
			writeError(w, http.StatusServiceUnavailable, "server auth token not configured")
			return
		}
		ip := clientIP(r)
		now := time.Now()
		if s.authLimiter != nil && s.authLimiter.isBlocked(ip, now) {
			w.Header().Set("Retry-After", "300")
			writeError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
			return
		}
		provided, ok := s.extractBearer(r)
		if !ok {
			if s.authLimiter != nil {
				s.authLimiter.recordFailure(ip, now)
			}
			writeError(w, http.StatusUnauthorized, "missing or invalid Authorization header")
			return
		}

		if s.isMasterToken(provided) {
			if s.authLimiter != nil {
				s.authLimiter.reset(ip)
			}
			next.ServeHTTP(w, r)
			return
		}

		if _, err := s.svc.AuthenticateDeviceToken(r.Context(), provided); err == nil {
			if s.authLimiter != nil {
				s.authLimiter.reset(ip)
			}
			next.ServeHTTP(w, r)
			return
		}

		if s.authLimiter != nil {
			s.authLimiter.recordFailure(ip, now)
		}
		writeError(w, http.StatusUnauthorized, "invalid or revoked token")
	})
}

func (s *Server) adminAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.authToken == "" {
			writeError(w, http.StatusServiceUnavailable, "server auth token not configured")
			return
		}
		ip := clientIP(r)
		now := time.Now()
		if s.authLimiter != nil && s.authLimiter.isBlocked(ip, now) {
			w.Header().Set("Retry-After", "300")
			writeError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
			return
		}
		provided, ok := s.extractBearer(r)
		if !ok {
			if s.authLimiter != nil {
				s.authLimiter.recordFailure(ip, now)
			}
			writeError(w, http.StatusUnauthorized, "missing or invalid Authorization header")
			return
		}
		if s.isMasterToken(provided) {
			if s.authLimiter != nil {
				s.authLimiter.reset(ip)
			}
			next.ServeHTTP(w, r)
			return
		}
		// Valid device token attempting admin endpoint -> 403 Forbidden
		if _, err := s.svc.AuthenticateDeviceToken(r.Context(), provided); err == nil {
			writeError(w, http.StatusForbidden, "admin master token required")
			return
		}
		if s.authLimiter != nil {
			s.authLimiter.recordFailure(ip, now)
		}
		writeError(w, http.StatusUnauthorized, "invalid token")
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": s.version,
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"message":            "pong",
		"version":            s.version,
		"server_time":        time.Now().UTC().Format(time.RFC3339),
		"git_mirror_enabled": s.gitMirrorEnabled,
	})
}

func inferServerURL(r *http.Request, explicit string) string {
	explicit = strings.TrimRight(strings.TrimSpace(explicit), "/")
	if explicit != "" {
		return explicit
	}
	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if proto == "" {
		if r.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	return fmt.Sprintf("%s://%s", proto, host)
}

func (s *Server) handleCreatePairingCode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label     string `json:"label"`
		ServerURL string `json:"server_url"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	}

	ticket, err := s.pairing.Create(req.Label, pairing.DefaultTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	serverURL := inferServerURL(r, req.ServerURL)
	qrObj, _ := json.Marshal(map[string]any{
		"v":    1,
		"url":  serverURL,
		"code": ticket.Code,
	})
	encodedTicket := base64.RawURLEncoding.EncodeToString(qrObj)
	qrPayload := "sdspair://v1/" + encodedTicket
	joinURL := serverURL + "/join?t=" + encodedTicket

	// Encode joinURL into QR so native iOS/Android camera apps open /join directly as a tappable link.
	pngBytes, err := qrcode.Encode(joinURL, qrcode.Medium, 256)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encode qr code")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"code":            ticket.Code,
		"formatted_code":  ticket.Code[:3] + " " + ticket.Code[3:],
		"label":           ticket.Label,
		"expires_at":      ticket.ExpiresAt.UTC().Format(time.RFC3339),
		"ttl_seconds":     int(pairing.DefaultTTL.Seconds()),
		"join_url":        joinURL,
		"qr_payload":      qrPayload,
		"qr_png_data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes),
	})
}

func (s *Server) handleClaimPairingCode(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	now := time.Now()
	if s.pairLimiter != nil && s.pairLimiter.isBlocked(ip, now) {
		w.Header().Set("Retry-After", "600")
		writeError(w, http.StatusTooManyRequests, "too many failed pairing attempts; please wait and try again")
		return
	}

	var req struct {
		Code       string `json:"code"`
		DeviceName string `json:"device_name"`
		Platform   string `json:"platform"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	ticket, err := s.pairing.Claim(req.Code)
	if err != nil {
		if s.pairLimiter != nil {
			s.pairLimiter.recordFailure(ip, now)
		}
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if s.pairLimiter != nil {
		s.pairLimiter.reset(ip)
	}

	name := strings.TrimSpace(req.DeviceName)
	if name == "" {
		name = ticket.Label
	}
	dev, rawToken, err := s.svc.RegisterDevice(r.Context(), name, req.Platform)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"device":         dev,
		"auth_token":     rawToken,
		"server_version": s.version,
	})
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.svc.ListDevices(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.svc.RevokeDevice(r.Context(), id); err != nil {
		if errors.Is(err, metastore.ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": id})
}

func (s *Server) handleAdminStorage(w http.ResponseWriter, r *http.Request) {
	stats, err := s.svc.GetStorageStats(r.Context(), s.dataDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAdminGC(w http.ResponseWriter, r *http.Request) {
	dryRun := strings.EqualFold(r.URL.Query().Get("dry_run"), "true") || r.URL.Query().Get("dry_run") == "1"
	purgedVaults := 0
	var purgedDevices int64
	if !dryRun {
		if n, err := s.svc.PurgeExpiredDisconnectedVaults(r.Context(), time.Now()); err == nil {
			purgedVaults = n
		}
		if n, err := s.svc.PurgeExpiredRevokedDevices(r.Context(), time.Now(), s.revokedRetention); err == nil {
			purgedDevices = n
		}
	}
	report, err := s.svc.GarbageCollectBlobs(r.Context(), dryRun)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dry_run":        report.DryRun,
		"scanned":        report.Scanned,
		"referenced":     report.Referenced,
		"deleted":        report.Deleted,
		"freed_bytes":    report.FreedBytes,
		"purged_vaults":  purgedVaults,
		"purged_devices": purgedDevices,
	})
}

func (s *Server) handleListVaults(w http.ResponseWriter, r *http.Request) {
	vaults, err := s.svc.ListVaults(r.Context(), false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vaults": vaults,
	})
}

func (s *Server) handleAdminListVaults(w http.ResponseWriter, r *http.Request) {
	vaults, err := s.svc.ListVaults(r.Context(), true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vaults":         vaults,
		"retention_days": int(s.retention.Hours() / 24),
	})
}

func (s *Server) handleRegisterVault(w http.ResponseWriter, r *http.Request) {
	var req struct {
		VaultID string `json:"vault_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	summary, resumed, err := s.svc.RegisterVault(r.Context(), req.VaultID)
	if err != nil {
		if errors.Is(err, syncsvc.ErrInvalidVault) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vault":               summary,
		"resumed_git_archive": resumed,
	})
}

func (s *Server) handleDisconnectVault(w http.ResponseWriter, r *http.Request) {
	vault := r.PathValue("vault")
	summary, err := s.svc.DisconnectVault(r.Context(), vault, s.retention)
	if err != nil {
		switch {
		case errors.Is(err, syncsvc.ErrInvalidVault):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, metastore.ErrNotFound):
			writeError(w, http.StatusNotFound, "vault_not_found")
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"disconnected": true,
		"vault":        summary,
	})
}

func (s *Server) handlePurgeVault(w http.ResponseWriter, r *http.Request) {
	vault := r.PathValue("vault")
	if err := s.svc.PurgeVault(r.Context(), vault); err != nil {
		switch {
		case errors.Is(err, syncsvc.ErrInvalidVault):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, metastore.ErrNotFound):
			writeError(w, http.StatusNotFound, "vault_not_found")
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"purged": true,
		"vault":  vault,
	})
}

func (s *Server) handleGetManifest(w http.ResponseWriter, r *http.Request) {
	vault := r.PathValue("vault")
	m, err := s.svc.GetManifest(r.Context(), vault)
	if err != nil {
		switch {
		case errors.Is(err, syncsvc.ErrInvalidVault):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, metastore.ErrVaultDisconnected):
			writeError(w, http.StatusGone, "vault_disconnected")
		case errors.Is(err, metastore.ErrNotFound):
			writeError(w, http.StatusNotFound, "vault_not_found")
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleMissingBlobs(w http.ResponseWriter, r *http.Request) {
	vault := r.PathValue("vault")
	if !syncsvc.ValidateVaultID(vault) {
		writeError(w, http.StatusBadRequest, syncsvc.ErrInvalidVault.Error())
		return
	}
	var req struct {
		Hashes []string `json:"hashes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	missing, err := s.svc.FindMissingBlobs(req.Hashes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"missing": missing})
}

func (s *Server) handlePutBlob(w http.ResponseWriter, r *http.Request) {
	vault := r.PathValue("vault")
	if !syncsvc.ValidateVaultID(vault) {
		writeError(w, http.StatusBadRequest, syncsvc.ErrInvalidVault.Error())
		return
	}
	hash := r.PathValue("hash")
	size, existed, err := s.svc.PutBlob(hash, r.Body)
	if err != nil {
		switch {
		case errors.Is(err, blobstore.ErrInvalidHash), errors.Is(err, blobstore.ErrHashMismatch):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, blobstore.ErrTooLarge):
			writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hash":    hash,
		"size":    size,
		"existed": existed,
	})
}

func (s *Server) handleGetBlob(w http.ResponseWriter, r *http.Request) {
	vault := r.PathValue("vault")
	if !syncsvc.ValidateVaultID(vault) {
		writeError(w, http.StatusBadRequest, syncsvc.ErrInvalidVault.Error())
		return
	}
	hash := r.PathValue("hash")
	rc, err := s.svc.OpenBlob(hash)
	if err != nil {
		switch {
		case errors.Is(err, blobstore.ErrInvalidHash):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, blobstore.ErrNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	defer rc.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("ETag", fmt.Sprintf("%q", hash))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (s *Server) handleCommit(w http.ResponseWriter, r *http.Request) {
	vault := r.PathValue("vault")
	var req struct {
		BaseRev  int64              `json:"base_rev"`
		DeviceID string             `json:"device_id"`
		Message  string             `json:"message"`
		Changes  []metastore.Change `json:"changes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	res, err := s.svc.Commit(r.Context(), metastore.CommitInput{
		VaultID:  vault,
		BaseRev:  req.BaseRev,
		DeviceID: req.DeviceID,
		Message:  req.Message,
		Changes:  req.Changes,
	})
	if err != nil {
		var conflictErr *metastore.ConflictError
		if errors.As(err, &conflictErr) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":      "revision conflict",
				"latest_rev": conflictErr.LatestRev,
				"base_rev":   conflictErr.BaseRev,
			})
			return
		}
		switch {
		case errors.Is(err, metastore.ErrVaultDisconnected):
			writeError(w, http.StatusGone, "vault_disconnected")
		case errors.Is(err, metastore.ErrNotFound):
			writeError(w, http.StatusNotFound, "vault_not_found")
		case errors.Is(err, syncsvc.ErrInvalidVault),
			errors.Is(err, syncsvc.ErrInvalidPath),
			errors.Is(err, syncsvc.ErrInvalidChange),
			errors.Is(err, syncsvc.ErrEmptyChanges),
			errors.Is(err, syncsvc.ErrDuplicatePath),
			errors.Is(err, syncsvc.ErrMissingBlob),
			errors.Is(err, syncsvc.ErrInvalidEncryption):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListRevisions(w http.ResponseWriter, r *http.Request) {
	vault := r.PathValue("vault")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))

	list, err := s.svc.ListRevisions(r.Context(), vault, limit, offset)
	if err != nil {
		if errors.Is(err, syncsvc.ErrInvalidVault) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleGetRevision(w http.ResponseWriter, r *http.Request) {
	vault := r.PathValue("vault")
	rev, err := strconv.ParseInt(r.PathValue("rev"), 10, 64)
	if err != nil || rev <= 0 {
		writeError(w, http.StatusBadRequest, "invalid revision number")
		return
	}
	snap, err := s.svc.GetRevisionSnapshot(r.Context(), vault, rev)
	if err != nil {
		switch {
		case errors.Is(err, syncsvc.ErrInvalidVault):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, metastore.ErrNotFound):
			writeError(w, http.StatusNotFound, "revision not found")
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleFileHistory(w http.ResponseWriter, r *http.Request) {
	vault := r.PathValue("vault")
	path := r.URL.Query().Get("path")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))

	entries, err := s.svc.GetFileHistory(r.Context(), vault, path, limit)
	if err != nil {
		if errors.Is(err, syncsvc.ErrInvalidVault) || errors.Is(err, syncsvc.ErrInvalidPath) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vault":   vault,
		"path":    path,
		"entries": entries,
	})
}
