package api

import (
	"context"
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
	"obsidian-sync-server/internal/cfauth"
	"obsidian-sync-server/internal/metastore"
	"obsidian-sync-server/internal/pairing"
	"obsidian-sync-server/internal/syncsvc"
	"obsidian-sync-server/internal/webui"
)

const (
	AuthModeToken            = "token"
	AuthModeCloudflareAccess = "cloudflare-access"
)

type CFVerifier interface {
	VerifyRequest(r *http.Request) (*cfauth.Claims, error)
}

type GitPushStatusProvider interface {
	PushStatuses() any
}

type Options struct {
	AuthMode          string
	CFVerifier        CFVerifier
	RevokedRetention  time.Duration
	TrustProxyHeaders bool
	GitPushStatuses   func() any
}

type principalKey struct{}

type authPrincipal struct {
	UserID   string
	Email    string
	Role     string // "admin" or "member"
	DeviceID string
	IsMaster bool
}

func withPrincipal(ctx context.Context, p authPrincipal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func principalFrom(ctx context.Context) authPrincipal {
	if p, ok := ctx.Value(principalKey{}).(authPrincipal); ok {
		return p
	}
	return authPrincipal{UserID: metastore.DefaultOwnerID, Role: "admin", IsMaster: true}
}

type Server struct {
	version           string
	authMode          string
	authToken         string
	cfVerifier        CFVerifier
	trustProxyHeaders bool
	gitMirrorEnabled  bool
	dataDir           string
	pluginDistDir     string
	retention         time.Duration
	revokedRetention  time.Duration
	svc               *syncsvc.Service
	gitPushStatuses   func() any
	pairing           *pairing.Manager
	authLimiter       *authFailureLimiter
	pairLimiter       *authFailureLimiter
}

func New(version, authToken string, gitMirrorEnabled bool, dataDir, pluginDistDir string, retention time.Duration, svc *syncsvc.Service) *Server {
	return NewWithOptions(version, authToken, gitMirrorEnabled, dataDir, pluginDistDir, retention, svc, Options{})
}

func NewWithOptions(version, authToken string, gitMirrorEnabled bool, dataDir, pluginDistDir string, retention time.Duration, svc *syncsvc.Service, opts Options) *Server {
	if retention <= 0 {
		retention = 30 * 24 * time.Hour
	}
	revokedRet := opts.RevokedRetention
	if revokedRet <= 0 {
		revokedRet = 3 * 24 * time.Hour
	}
	mode := strings.ToLower(strings.TrimSpace(opts.AuthMode))
	if mode != AuthModeCloudflareAccess {
		mode = AuthModeToken
	}
	return &Server{
		version:           version,
		authMode:          mode,
		authToken:         authToken,
		cfVerifier:        opts.CFVerifier,
		trustProxyHeaders: opts.TrustProxyHeaders,
		gitMirrorEnabled:  gitMirrorEnabled,
		dataDir:           dataDir,
		pluginDistDir:     pluginDistDir,
		retention:         retention,
		revokedRetention:  revokedRet,
		svc:               svc,
		gitPushStatuses:   opts.GitPushStatuses,
		pairing:           pairing.NewManager(),
		authLimiter:       newAuthFailureLimiter(20, 5*time.Minute),
		pairLimiter:       newAuthFailureLimiter(5, 10*time.Minute),
	}
}

func (s *Server) clientIP(r *http.Request) string {
	return resolveClientIP(r, s.isCloudflareMode(), s.trustProxyHeaders)
}

func (s *Server) isCloudflareMode() bool {
	return s.authMode == AuthModeCloudflareAccess
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("POST /api/pair/claim", s.handleClaimPairingCode)

	// Device-or-Admin authenticated Sync API (strictly scoped by principal.UserID)
	deviceMux := http.NewServeMux()
	deviceMux.HandleFunc("GET /api/ping", s.handlePing)
	deviceMux.HandleFunc("GET /api/vaults", s.handleListVaults)
	deviceMux.HandleFunc("POST /api/vaults", s.handleRegisterVault)
	deviceMux.HandleFunc("DELETE /api/vaults/{vault}", s.handleDisconnectVault)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/manifest", s.handleGetManifest)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/changes", s.handleWaitForChange)
	deviceMux.HandleFunc("POST /api/vaults/{vault}/blobs/missing", s.handleMissingBlobs)
	deviceMux.HandleFunc("PUT /api/vaults/{vault}/blobs/{hash}", s.handlePutBlob)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/blobs/{hash}", s.handleGetBlob)
	deviceMux.HandleFunc("POST /api/vaults/{vault}/commit", s.handleCommit)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/revisions", s.handleListRevisions)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/revisions/{rev}", s.handleGetRevision)
	deviceMux.HandleFunc("GET /api/vaults/{vault}/history", s.handleFileHistory)

	// Self-service authenticated user API (Cloudflare Access Member/Admin OR Master Token)
	meMux := http.NewServeMux()
	meMux.HandleFunc("GET /api/me/profile", s.handleMeProfile)
	meMux.HandleFunc("POST /api/me/pairing-codes", s.handleCreatePairingCode)
	meMux.HandleFunc("GET /api/me/devices", s.handleMeListDevices)
	meMux.HandleFunc("DELETE /api/me/devices/{id}", s.handleMeRevokeDevice)
	meMux.HandleFunc("GET /api/me/vaults", s.handleMeListVaults)
	meMux.HandleFunc("POST /api/me/vaults/{vault}/disconnect", s.handleDisconnectVault)
	meMux.HandleFunc("DELETE /api/me/vaults/{vault}/purge", s.handlePurgeVault)
	meMux.HandleFunc("GET /api/me/storage", s.handleMeStorage)

	// Admin-only management API (Admin CF Access user OR Master SYNC_AUTH_TOKEN)
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("POST /api/admin/pairing-codes", s.handleCreatePairingCode)
	adminMux.HandleFunc("GET /api/admin/devices", s.handleAdminListDevices)
	adminMux.HandleFunc("DELETE /api/admin/devices/{id}", s.handleAdminRevokeDevice)
	adminMux.HandleFunc("GET /api/admin/vaults", s.handleAdminListVaults)
	adminMux.HandleFunc("POST /api/admin/vaults/{vault}/disconnect", s.handleAdminDisconnectVault)
	adminMux.HandleFunc("DELETE /api/admin/vaults/{vault}/purge", s.handleAdminPurgeVault)
	adminMux.HandleFunc("GET /api/admin/storage", s.handleAdminStorage)
	adminMux.HandleFunc("POST /api/admin/gc", s.handleAdminGC)
	adminMux.HandleFunc("GET /api/admin/users", s.handleAdminListUsers)
	adminMux.HandleFunc("POST /api/admin/users", s.handleAdminCreateUser)
	adminMux.HandleFunc("PATCH /api/admin/users/{id}", s.handleAdminUpdateUser)
	adminMux.HandleFunc("DELETE /api/admin/users/{id}", s.handleAdminDeleteUser)

	mux.Handle("/api/me/", s.webUserAuthMiddleware(meMux))
	mux.Handle("/api/admin/", s.adminAuthMiddleware(adminMux))
	mux.Handle("/api/", s.deviceOrAdminAuthMiddleware(deviceMux))

	serveLocalInstaller := !s.isCloudflareMode()
	mux.Handle("/", webui.Handler(s.pluginDistDir, serveLocalInstaller))

	return s.securityHeadersMiddleware(s.loggingMiddleware(mux))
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

// Unwrap lets http.ResponseController reach the underlying connection.
func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

const blobReadIdleTimeout = 60 * time.Second

// idleTimeoutReader aborts an upload that stops making progress, while still allowing large
// uploads over slow connections to take as long as they need.
type idleTimeoutReader struct {
	r       io.Reader
	rc      *http.ResponseController
	timeout time.Duration
}

func (t *idleTimeoutReader) Read(p []byte) (int, error) {
	_ = t.rc.SetReadDeadline(time.Now().Add(t.timeout))
	return t.r.Read(p)
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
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

// authenticateCloudflareUser cryptographically verifies Cf-Access-Jwt-Assertion and resolves the allowlisted user.
func (s *Server) authenticateCloudflareUser(r *http.Request) (*metastore.User, int, string) {
	if s.cfVerifier == nil {
		return nil, http.StatusServiceUnavailable, "cloudflare access verifier not configured"
	}
	claims, err := s.cfVerifier.VerifyRequest(r)
	if err != nil {
		return nil, http.StatusUnauthorized, "invalid cloudflare access authentication"
	}
	u, err := s.svc.GetUserByEmail(r.Context(), claims.Email)
	if err != nil {
		if errors.Is(err, metastore.ErrNotFound) {
			return nil, http.StatusForbidden, "account email is not on the server allowlist"
		}
		return nil, http.StatusInternalServerError, "failed to load user profile"
	}
	if u.Status != "active" {
		return nil, http.StatusForbidden, "user account is disabled"
	}
	return u, http.StatusOK, ""
}

// webUserAuthMiddleware authenticates any active user for /api/me/* (Cloudflare Access JWT or Master Token).
func (s *Server) webUserAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.isCloudflareMode() {
			// Allow Cloudflare Access JWT primarily; fall back to optional Master Token for CLI automation.
			if r.Header.Get(cfauth.HeaderJWTAssertion) != "" {
				u, code, msg := s.authenticateCloudflareUser(r)
				if code != http.StatusOK {
					writeError(w, code, msg)
					return
				}
				p := authPrincipal{UserID: u.ID, Email: u.Email, Role: u.Role}
				next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), p)))
				return
			}
			if provided, ok := s.extractBearer(r); ok && s.isMasterToken(provided) {
				u, _ := s.svc.GetUserByID(r.Context(), metastore.DefaultOwnerID)
				email := metastore.DefaultAdminEmail
				if u != nil {
					email = u.Email
				}
				p := authPrincipal{UserID: metastore.DefaultOwnerID, Email: email, Role: "admin", IsMaster: true}
				next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), p)))
				return
			}
			writeError(w, http.StatusUnauthorized, "cloudflare access authentication required")
			return
		}

		// Token mode: strictly requires Master Token.
		if s.authToken == "" {
			writeError(w, http.StatusServiceUnavailable, "server auth token not configured")
			return
		}
		ip := s.clientIP(r)
		now := time.Now()
		if s.authLimiter != nil && s.authLimiter.isBlocked(ip, now) {
			w.Header().Set("Retry-After", "300")
			writeError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
			return
		}
		provided, ok := s.extractBearer(r)
		if !ok || !s.isMasterToken(provided) {
			if s.authLimiter != nil {
				s.authLimiter.recordFailure(ip, now)
			}
			writeError(w, http.StatusUnauthorized, "invalid or missing token")
			return
		}
		if s.authLimiter != nil {
			s.authLimiter.reset(ip)
		}
		u, _ := s.svc.GetUserByID(r.Context(), metastore.DefaultOwnerID)
		email := metastore.DefaultAdminEmail
		if u != nil {
			email = u.Email
		}
		p := authPrincipal{UserID: metastore.DefaultOwnerID, Email: email, Role: "admin", IsMaster: true}
		next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), p)))
	})
}

// deviceOrAdminAuthMiddleware authenticates Sync API (/api/ping, /api/vaults/*).
func (s *Server) deviceOrAdminAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isCloudflareMode() && s.authToken == "" {
			writeError(w, http.StatusServiceUnavailable, "server auth token not configured")
			return
		}
		ip := s.clientIP(r)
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
			u, _ := s.svc.GetUserByID(r.Context(), metastore.DefaultOwnerID)
			email := metastore.DefaultAdminEmail
			if u != nil {
				email = u.Email
			}
			p := authPrincipal{UserID: metastore.DefaultOwnerID, Email: email, Role: "admin", IsMaster: true}
			next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), p)))
			return
		}

		dev, err := s.svc.AuthenticateDeviceToken(r.Context(), provided)
		if err == nil {
			if s.authLimiter != nil {
				s.authLimiter.reset(ip)
			}
			p := authPrincipal{
				UserID:   dev.OwnerUserID,
				Email:    dev.OwnerEmail,
				Role:     "member",
				DeviceID: dev.ID,
			}
			next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), p)))
			return
		}
		if errors.Is(err, metastore.ErrUserDisabled) {
			writeError(w, http.StatusForbidden, "user account is disabled")
			return
		}

		if s.authLimiter != nil {
			s.authLimiter.recordFailure(ip, now)
		}
		writeError(w, http.StatusUnauthorized, "invalid or revoked token")
	})
}

// adminAuthMiddleware authenticates /api/admin/* (Admin Cloudflare Access user OR Master Token).
func (s *Server) adminAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.isCloudflareMode() && r.Header.Get(cfauth.HeaderJWTAssertion) != "" {
			u, code, msg := s.authenticateCloudflareUser(r)
			if code != http.StatusOK {
				writeError(w, code, msg)
				return
			}
			if u.Role != "admin" {
				writeError(w, http.StatusForbidden, "administrator role required")
				return
			}
			p := authPrincipal{UserID: u.ID, Email: u.Email, Role: "admin"}
			next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), p)))
			return
		}

		if !s.isCloudflareMode() && s.authToken == "" {
			writeError(w, http.StatusServiceUnavailable, "server auth token not configured")
			return
		}
		ip := s.clientIP(r)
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
			p := authPrincipal{UserID: metastore.DefaultOwnerID, Role: "admin", IsMaster: true}
			next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), p)))
			return
		}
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
	if s.isCloudflareMode() {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": s.version,
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"message":            "pong",
		"version":            s.version,
		"server_time":        time.Now().UTC().Format(time.RFC3339),
		"git_mirror_enabled": s.gitMirrorEnabled,
		"require_e2ee":       s.svc.RequireE2EE(),
		"max_blob_bytes":     s.svc.MaxBlobBytes(),
		"auth_mode":          s.authMode,
		"user_email":         p.Email,
	})
}

func (s *Server) handleMeProfile(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	u, err := s.svc.GetUserByID(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_mode":          s.authMode,
		"server_version":     s.version,
		"git_mirror_enabled": s.gitMirrorEnabled,
		"require_e2ee":       s.svc.RequireE2EE(),
		"retention_days":     int(s.retention.Hours() / 24),
		"user":               u,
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
	p := principalFrom(r.Context())
	var req struct {
		Label     string `json:"label"`
		ServerURL string `json:"server_url"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	}

	highEntropy := s.isCloudflareMode()
	ticket, err := s.pairing.CreateForUser(p.UserID, req.Label, pairing.DefaultTTL, highEntropy)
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

	pngBytes, err := qrcode.Encode(joinURL, qrcode.Medium, 256)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encode qr code")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"code":            ticket.Code,
		"formatted_code":  pairing.FormatCode(ticket.Code),
		"label":           ticket.Label,
		"expires_at":      ticket.ExpiresAt.UTC().Format(time.RFC3339),
		"ttl_seconds":     int(pairing.DefaultTTL.Seconds()),
		"join_url":        joinURL,
		"qr_payload":      qrPayload,
		"qr_png_data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes),
	})
}

func (s *Server) handleClaimPairingCode(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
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
	dev, rawToken, err := s.svc.RegisterDeviceForUser(r.Context(), ticket.OwnerUserID, name, req.Platform)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"device":         dev,
		"auth_token":     rawToken,
		"server_version": s.version,
		"require_e2ee":   s.svc.RequireE2EE(),
	})
}

// ---------------------------------------------------------------------------
// Self-service (/api/me/*) handlers
// ---------------------------------------------------------------------------

func (s *Server) handleMeListDevices(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	devices, err := s.svc.ListDevicesForUser(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (s *Server) handleMeRevokeDevice(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	if err := s.svc.RevokeDeviceForUser(r.Context(), p.UserID, id); err != nil {
		if errors.Is(err, metastore.ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": id})
}

func (s *Server) handleMeListVaults(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	vaults, err := s.svc.ListVaultsForUser(r.Context(), p.UserID, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vaults":         vaults,
		"retention_days": int(s.retention.Hours() / 24),
	})
}

func (s *Server) handleMeStorage(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	stats, err := s.svc.GetUserStorageStats(r.Context(), p.UserID, s.dataDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// ---------------------------------------------------------------------------
// Admin (/api/admin/*) handlers
// ---------------------------------------------------------------------------

func (s *Server) handleAdminListDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.svc.ListDevices(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (s *Server) handleAdminRevokeDevice(w http.ResponseWriter, r *http.Request) {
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
	if s.gitPushStatuses == nil {
		writeJSON(w, http.StatusOK, stats)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		*syncsvc.StorageStats
		GitMirrorPushStatus any `json:"git_mirror_push_status,omitempty"`
	}{
		StorageStats:        stats,
		GitMirrorPushStatus: s.gitPushStatuses(),
	})
}

func (s *Server) handleAdminGC(w http.ResponseWriter, r *http.Request) {
	dryRun := strings.EqualFold(r.URL.Query().Get("dry_run"), "true") || r.URL.Query().Get("dry_run") == "1"
	force := strings.EqualFold(r.URL.Query().Get("force"), "true") || r.URL.Query().Get("force") == "1"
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
	report, err := s.svc.GarbageCollectBlobsWithOptions(r.Context(), dryRun, force)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dry_run":        report.DryRun,
		"scanned":        report.Scanned,
		"referenced":     report.Referenced,
		"deleted":        report.Deleted,
		"skipped_recent": report.SkippedRecent,
		"freed_bytes":    report.FreedBytes,
		"purged_vaults":  purgedVaults,
		"purged_devices": purgedDevices,
	})
}

func (s *Server) handleAdminListVaults(w http.ResponseWriter, r *http.Request) {
	vaults, err := s.svc.ListAllVaults(r.Context(), true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vaults":         vaults,
		"retention_days": int(s.retention.Hours() / 24),
	})
}

func (s *Server) handleAdminDisconnectVault(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	owner := strings.TrimSpace(r.URL.Query().Get("owner"))
	if owner == "" {
		owner = p.UserID
	}
	vault := r.PathValue("vault")
	summary, err := s.svc.DisconnectVaultForUser(r.Context(), owner, vault, s.retention)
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

func (s *Server) handleAdminPurgeVault(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	owner := strings.TrimSpace(r.URL.Query().Get("owner"))
	if owner == "" {
		owner = p.UserID
	}
	vault := r.PathValue("vault")
	if err := s.svc.PurgeVaultForUser(r.Context(), owner, vault); err != nil {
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

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.svc.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	stats, _ := s.svc.GetStorageStats(r.Context(), s.dataDir)
	var usage map[string]syncsvc.UserStorageSummary
	if stats != nil {
		usage = stats.Users
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users": users,
		"usage": usage,
	})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		QuotaMB     int64  `json:"quota_mb"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	var quotaBytes int64
	if req.QuotaMB > 0 {
		quotaBytes = req.QuotaMB * 1024 * 1024
	}
	u, err := s.svc.CreateUser(r.Context(), req.Email, req.DisplayName, req.Role, quotaBytes)
	if err != nil {
		switch {
		case errors.Is(err, syncsvc.ErrInvalidEmail):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, metastore.ErrEmailExists):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		DisplayName *string `json:"display_name"`
		Role        string  `json:"role"`
		Status      string  `json:"status"`
		QuotaMB     int64   `json:"quota_mb"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	var quotaBytes int64
	if req.QuotaMB > 0 {
		quotaBytes = req.QuotaMB * 1024 * 1024
	}
	u, err := s.svc.UpdateUser(r.Context(), id, req.Role, req.Status, quotaBytes, req.DisplayName)
	if err != nil {
		if errors.Is(err, metastore.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p := principalFrom(r.Context())
	if id == p.UserID || id == metastore.DefaultOwnerID {
		writeError(w, http.StatusBadRequest, "cannot delete your own account or default admin")
		return
	}
	if err := s.svc.DeleteUser(r.Context(), id); err != nil {
		if errors.Is(err, metastore.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

// ---------------------------------------------------------------------------
// Sync API handlers (Strictly scoped to principal.UserID)
// ---------------------------------------------------------------------------

func (s *Server) handleListVaults(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	vaults, err := s.svc.ListVaultsForUser(r.Context(), p.UserID, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vaults":       vaults,
		"require_e2ee": s.svc.RequireE2EE(),
	})
}

func (s *Server) handleRegisterVault(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	var req struct {
		VaultID        string `json:"vault_id"`
		EncryptionMode string `json:"encryption_mode"`
		KDFSalt        string `json:"kdf_salt"`
		KeyCheck       string `json:"key_check"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	summary, resumed, err := s.svc.RegisterVaultForUser(r.Context(), p.UserID, req.VaultID, metastore.RegisterVaultOptions{
		EncryptionMode: req.EncryptionMode,
		KDFSalt:        req.KDFSalt,
		KeyCheck:       req.KeyCheck,
	})
	if err != nil {
		if errors.Is(err, syncsvc.ErrInvalidVault) ||
			errors.Is(err, syncsvc.ErrInvalidEncryption) ||
			errors.Is(err, syncsvc.ErrEncryptionRequired) {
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
	p := principalFrom(r.Context())
	vault := r.PathValue("vault")
	summary, err := s.svc.DisconnectVaultForUser(r.Context(), p.UserID, vault, s.retention)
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
	p := principalFrom(r.Context())
	vault := r.PathValue("vault")
	if err := s.svc.PurgeVaultForUser(r.Context(), p.UserID, vault); err != nil {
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
	p := principalFrom(r.Context())
	vault := r.PathValue("vault")
	// known_rev is an optimization hint only: anything unusable falls back to the full manifest.
	knownRev, parseErr := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("known_rev")), 10, 64)
	if parseErr != nil || knownRev < 0 {
		knownRev = 0
	}
	m, err := s.svc.GetManifestIfChangedForUser(r.Context(), p.UserID, vault, knownRev)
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
	m.MaxBlobBytes = s.svc.MaxBlobBytes()
	m.LongPollSeconds = int(maxLongPoll / time.Second)
	if rawBaseRev := strings.TrimSpace(r.URL.Query().Get("base_rev")); rawBaseRev != "" {
		if baseRev, parseErr := strconv.ParseInt(rawBaseRev, 10, 64); parseErr == nil && baseRev > 0 {
			if createdAt, revErr := s.svc.GetRevisionCreatedAtForUser(r.Context(), p.UserID, vault, baseRev); revErr == nil {
				m.BaseRevCreatedAt = createdAt
			}
		}
	}
	writeJSON(w, http.StatusOK, m)
}

// maxLongPoll stays well below the idle timeouts of common reverse proxies (60 s for nginx, 100 s for Cloudflare).
const maxLongPoll = 25 * time.Second

// handleWaitForChange answers as soon as the vault's revision differs from known_rev, or after the
// requested wait. It reports only the revision; clients then run a normal sync.
func (s *Server) handleWaitForChange(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	knownRev, err := strconv.ParseInt(query.Get("known_rev"), 10, 64)
	if err != nil || knownRev < 0 {
		writeError(w, http.StatusBadRequest, "known_rev must be a non-negative integer")
		return
	}
	wait := maxLongPoll
	if raw := query.Get("wait"); raw != "" {
		seconds, err := strconv.Atoi(raw)
		if err != nil || seconds < 0 {
			writeError(w, http.StatusBadRequest, "wait must be a non-negative number of seconds")
			return
		}
		if seconds < int(maxLongPoll/time.Second) {
			wait = time.Duration(seconds) * time.Second
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	rev, err := s.svc.WaitForRevisionForUser(r.Context(), principalFrom(r.Context()).UserID, r.PathValue("vault"), knownRev, wait)
	if err != nil {
		switch {
		case r.Context().Err() != nil:
			// The client went away; nobody is left to read a reply.
		case errors.Is(err, syncsvc.ErrInvalidVault):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, metastore.ErrVaultDisconnected):
			writeError(w, http.StatusGone, "vault_disconnected")
		case errors.Is(err, metastore.ErrNotFound):
			writeError(w, http.StatusNotFound, "vault_not_found")
		case errors.Is(err, syncsvc.ErrShuttingDown):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rev": rev, "changed": rev != knownRev})
}

func (s *Server) handleMissingBlobs(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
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
	missing, err := s.svc.FindMissingBlobsForUser(p.UserID, req.Hashes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"missing": missing})
}

func (s *Server) handlePutBlob(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	vault := r.PathValue("vault")
	if !syncsvc.ValidateVaultID(vault) {
		writeError(w, http.StatusBadRequest, syncsvc.ErrInvalidVault.Error())
		return
	}
	hash := r.PathValue("hash")
	rc := http.NewResponseController(w)
	body := &idleTimeoutReader{r: r.Body, rc: rc, timeout: blobReadIdleTimeout}
	size, existed, err := s.svc.PutBlobForUser(r.Context(), p.UserID, hash, body)
	if err == nil {
		// Keep the connection reusable; after a failed read the deadline must stay in place.
		_ = rc.SetReadDeadline(time.Time{})
	}
	if err != nil {
		switch {
		case errors.Is(err, blobstore.ErrInvalidHash), errors.Is(err, blobstore.ErrHashMismatch):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, blobstore.ErrTooLarge):
			writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		case errors.Is(err, syncsvc.ErrQuotaExceeded):
			writeError(w, http.StatusInsufficientStorage, err.Error())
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
	p := principalFrom(r.Context())
	vault := r.PathValue("vault")
	if !syncsvc.ValidateVaultID(vault) {
		writeError(w, http.StatusBadRequest, syncsvc.ErrInvalidVault.Error())
		return
	}
	hash := r.PathValue("hash")
	rc, err := s.svc.OpenBlobForUser(p.UserID, hash)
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
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	w.Header().Set("ETag", fmt.Sprintf("%q", hash))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (s *Server) handleCommit(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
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
		OwnerUserID: p.UserID,
		VaultID:     vault,
		BaseRev:     req.BaseRev,
		DeviceID:    req.DeviceID,
		Message:     req.Message,
		Changes:     req.Changes,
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
			errors.Is(err, syncsvc.ErrInvalidEncryption),
			errors.Is(err, syncsvc.ErrEncryptionRequired):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListRevisions(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	vault := r.PathValue("vault")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))

	list, err := s.svc.ListRevisionsForUser(r.Context(), p.UserID, vault, limit, offset)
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
	p := principalFrom(r.Context())
	vault := r.PathValue("vault")
	rev, err := strconv.ParseInt(r.PathValue("rev"), 10, 64)
	if err != nil || rev <= 0 {
		writeError(w, http.StatusBadRequest, "invalid revision number")
		return
	}
	snap, err := s.svc.GetRevisionSnapshotForUser(r.Context(), p.UserID, vault, rev)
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
	p := principalFrom(r.Context())
	vault := r.PathValue("vault")
	path := r.URL.Query().Get("path")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))

	entries, err := s.svc.GetFileHistoryForUser(r.Context(), p.UserID, vault, path, limit)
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
