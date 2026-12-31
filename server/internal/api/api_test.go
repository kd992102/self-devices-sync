package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidian-sync-server/internal/blobstore"
	"obsidian-sync-server/internal/cfauth"
	"obsidian-sync-server/internal/metastore"
	"obsidian-sync-server/internal/syncsvc"
)

func newTestServer(t *testing.T, token string) (*Server, http.Handler) {
	t.Helper()
	root := t.TempDir()
	bs, err := blobstore.New(filepath.Join(root, "blobs"), 1024*1024)
	if err != nil {
		t.Fatalf("blobstore.New: %v", err)
	}
	ms, err := metastore.Open(filepath.Join(root, "sync.db"))
	if err != nil {
		t.Fatalf("metastore.Open: %v", err)
	}
	t.Cleanup(func() { _ = ms.Close() })

	pluginDist := filepath.Join(root, "plugin-dist")
	_ = os.MkdirAll(pluginDist, 0o750)
	_ = os.WriteFile(filepath.Join(pluginDist, "manifest.json"), []byte(`{"id":"self-devices-sync"}`), 0o640)

	svc := syncsvc.New(bs, ms, nil)
	srv := New("test", token, false, root, pluginDist, 30*24*time.Hour, svc)
	return srv, srv.Handler()
}

func sha256Of(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestAPIEndToEndAndGC(t *testing.T) {
	const token = "super-secret-token"
	_, h := newTestServer(t, token)

	// 1. /healthz works without auth
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz got %d", rec.Code)
	}

	// 2. /api/ping rejects missing auth
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ping", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth ping got %d", rec.Code)
	}

	// 3. Register vault explicitly, upload blob, and commit
	req := httptest.NewRequest(http.MethodPost, "/api/vaults", strings.NewReader(`{"vault_id":"MyVault"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("register vault got %d: %s", rec.Code, rec.Body.String())
	}

	payload := []byte("# Open Source Sync\nHello!\n")
	hash := sha256Of(payload)

	req = httptest.NewRequest(http.MethodPut, "/api/vaults/MyVault/blobs/"+hash, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("put blob got %d: %s", rec.Code, rec.Body.String())
	}

	commitBody, _ := json.Marshal(map[string]any{
		"base_rev":  0,
		"device_id": "test-dev",
		"message":   "init",
		"changes": []map[string]any{
			{"path": "hello.md", "op": "upsert", "hash": hash, "size": len(payload), "mtime_ms": 1000, "is_text": true},
		},
	})
	req = httptest.NewRequest(http.MethodPost, "/api/vaults/MyVault/commit", bytes.NewReader(commitBody))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("commit got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Stale commit returns 409 Conflict
	req = httptest.NewRequest(http.MethodPost, "/api/vaults/MyVault/commit", bytes.NewReader(commitBody))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict, got %d", rec.Code)
	}

	// 4b. Storage stats API reports service and per-vault disk usage
	req = httptest.NewRequest(http.MethodGet, "/api/admin/storage", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("storage stats got %d: %s", rec.Code, rec.Body.String())
	}
	var storageStats syncsvc.StorageStats
	if err := json.Unmarshal(rec.Body.Bytes(), &storageStats); err != nil {
		t.Fatalf("decode storage stats: %v", err)
	}
	mvStats, ok := storageStats.Vaults["MyVault"]
	if !ok || mvStats.CurrentBytes != int64(len(payload)) || mvStats.BlobsDiskBytes <= 0 || storageStats.Service.TotalBytes <= 0 {
		t.Fatalf("unexpected storage stats: %+v", storageStats)
	}

	// 5. Disconnect vault -> sync returns 410 Gone, sync state cleared so GC reclaims orphan blob
	req = httptest.NewRequest(http.MethodPost, "/api/admin/vaults/MyVault/disconnect", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("disconnect vault got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/vaults/MyVault/manifest", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone for disconnected vault manifest, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/vaults/MyVault/commit", bytes.NewReader(commitBody))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone for disconnected vault commit, got %d", rec.Code)
	}

	// Default GC respects the 24h grace period for recently uploaded blobs
	req = httptest.NewRequest(http.MethodPost, "/api/admin/gc", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("gc default got %d", rec.Code)
	}
	var report syncsvc.GCReport
	_ = json.Unmarshal(rec.Body.Bytes(), &report)
	if report.DryRun || report.Deleted != 0 || report.SkippedRecent != 1 {
		t.Fatalf("expected recent orphan blob to be protected by grace period, got: %+v", report)
	}

	// Forced dry-run GC reports 1 orphan without deleting
	req = httptest.NewRequest(http.MethodPost, "/api/admin/gc?dry_run=true&force=true", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("gc dry_run got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &report)
	if !report.DryRun || report.Deleted != 1 {
		t.Fatalf("unexpected dry_run gc report: %+v", report)
	}

	// Forced real GC deletes the orphan blob
	req = httptest.NewRequest(http.MethodPost, "/api/admin/gc?force=true", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("gc real got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &report)
	if report.DryRun || report.Deleted != 1 || report.FreedBytes <= 0 {
		t.Fatalf("unexpected real gc report: %+v", report)
	}

	// Purge disconnected archive removes vault completely -> 404 Not Found
	req = httptest.NewRequest(http.MethodDelete, "/api/admin/vaults/MyVault/purge", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("purge vault got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/vaults/MyVault/manifest", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after purge, got %d", rec.Code)
	}

	// Blob should now return 404
	req = httptest.NewRequest(http.MethodGet, "/api/vaults/MyVault/blobs/"+hash, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after GC, got %d", rec.Code)
	}
}

func TestAuthRateLimiterBlocksBruteForce(t *testing.T) {
	srv, h := newTestServer(t, "real-token")
	srv.authLimiter = newAuthFailureLimiter(3, time.Minute)

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
		req.RemoteAddr = "203.0.113.10:12345"
		req.Header.Set("Authorization", "Bearer wrong")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, rec.Code)
		}
	}

	// 4th request from same IP must be rate-limited (429)
	req := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req.RemoteAddr = "203.0.113.10:12345"
	req.Header.Set("Authorization", "Bearer real-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests, got %d", rec.Code)
	}

	// Different IP still succeeds
	req2 := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req2.RemoteAddr = "203.0.113.99:54321"
	req2.Header.Set("Authorization", "Bearer real-token")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("different IP expected 200, got %d", rec2.Code)
	}
}

func TestDevicePairingQRClaimAndRevocation(t *testing.T) {
	const adminToken = "admin-master-secret"
	_, h := newTestServer(t, adminToken)

	// 1. Web UI HTML, /join, installers, and /plugin/manifest.json are served cleanly
	for _, tc := range []struct {
		path   string
		needle string
	}{
		{"/", "Self Devices Sync"},
		{"/join", "obsidian://self-devices-sync-pair"},
		{"/install.ps1", "SDS_VAULT"},
		{"/install.sh", "/api/pair/claim"},
		{"/plugin/manifest.json", "self-devices-sync"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.needle) {
			t.Fatalf("GET %s expected 200 containing %q, got %d", tc.path, tc.needle, rec.Code)
		}
	}

	// 2. Admin generates 6-digit pairing code + QR PNG + /join URL
	req := httptest.NewRequest(http.MethodPost, "/api/admin/pairing-codes",
		strings.NewReader(`{"label":"Test iPhone","server_url":"https://sync.example.ts.net"}`))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create pairing code got %d: %s", rec.Code, rec.Body.String())
	}

	var pairRes struct {
		Code         string `json:"code"`
		JoinURL      string `json:"join_url"`
		QRPayload    string `json:"qr_payload"`
		QRPngDataURL string `json:"qr_png_data_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pairRes); err != nil {
		t.Fatalf("decode pairing response: %v", err)
	}
	if len(pairRes.Code) != 6 ||
		!strings.HasPrefix(pairRes.JoinURL, "https://sync.example.ts.net/join?t=") ||
		!strings.HasPrefix(pairRes.QRPayload, "sdspair://v1/") ||
		!strings.HasPrefix(pairRes.QRPngDataURL, "data:image/png;base64,") {
		t.Fatalf("unexpected pairing response: %+v", pairRes)
	}

	// 3. New device claims 6-digit code (public endpoint, no admin token needed)
	claimBody, _ := json.Marshal(map[string]any{
		"code":        pairRes.Code[:3] + " " + pairRes.Code[3:],
		"device_name": "Demo iPhone",
		"platform":    "ios",
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/pair/claim", bytes.NewReader(claimBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("claim got %d: %s", rec.Code, rec.Body.String())
	}

	var claimRes struct {
		Device struct {
			ID string `json:"id"`
		} `json:"device"`
		AuthToken string `json:"auth_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &claimRes)
	if !strings.HasPrefix(claimRes.AuthToken, "sds_dev_") || claimRes.Device.ID == "" {
		t.Fatalf("unexpected claim response: %+v", claimRes)
	}

	// 4. Device token works for /api/ping and /api/vaults
	req = httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req.Header.Set("Authorization", "Bearer "+claimRes.AuthToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("device ping expected 200, got %d", rec.Code)
	}

	// 5. Device token is FORBIDDEN (403) on admin endpoints
	req = httptest.NewRequest(http.MethodGet, "/api/admin/devices", nil)
	req.Header.Set("Authorization", "Bearer "+claimRes.AuthToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("device accessing admin endpoint expected 403, got %d", rec.Code)
	}

	// 6. Admin revokes the device -> device token immediately returns 401
	req = httptest.NewRequest(http.MethodDelete, "/api/admin/devices/"+claimRes.Device.ID, nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke device got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req.Header.Set("Authorization", "Bearer "+claimRes.AuthToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked device ping expected 401, got %d", rec.Code)
	}
}

type stubCFVerifier struct {
	emailsByToken map[string]string
}

func (s *stubCFVerifier) VerifyRequest(r *http.Request) (*cfauth.Claims, error) {
	raw := r.Header.Get(cfauth.HeaderJWTAssertion)
	if raw == "" {
		return nil, cfauth.ErrMissingToken
	}
	email, ok := s.emailsByToken[raw]
	if !ok {
		return nil, cfauth.ErrSignatureCheck
	}
	return &cfauth.Claims{Email: email, Subject: "sub-" + email}, nil
}

func TestCloudflareAccessMultiUserRBACAndIsolation(t *testing.T) {
	root := t.TempDir()
	bs, err := blobstore.New(filepath.Join(root, "blobs"), 1024*1024)
	if err != nil {
		t.Fatalf("blobstore.New: %v", err)
	}
	ms, err := metastore.Open(filepath.Join(root, "sync.db"))
	if err != nil {
		t.Fatalf("metastore.Open: %v", err)
	}
	t.Cleanup(func() { _ = ms.Close() })

	pluginDist := filepath.Join(root, "plugin-dist")
	_ = os.MkdirAll(pluginDist, 0o750)
	_ = os.WriteFile(filepath.Join(pluginDist, "main.js"), []byte("console.log('plugin')"), 0o640)

	svc := syncsvc.New(bs, ms, nil)
	svc.SetRequireE2EE(true)
	if err := svc.MigrateDefaultOwnerEmail(t.Context(), "admin@example.com"); err != nil {
		t.Fatalf("MigrateDefaultOwnerEmail: %v", err)
	}
	if _, err := svc.CreateUser(t.Context(), "alice@example.com", "Alice", "member", 1024*1024); err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	if _, err := svc.CreateUser(t.Context(), "bob@example.com", "Bob", "member", 128); err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}

	ver := &stubCFVerifier{
		emailsByToken: map[string]string{
			"jwt-admin":    "admin@example.com",
			"jwt-alice":    "alice@example.com",
			"jwt-bob":      "bob@example.com",
			"jwt-stranger": "stranger@example.com",
		},
	}

	srv := NewWithOptions("0.4.0", "", false, root, pluginDist, 30*24*time.Hour, svc, Options{
		AuthMode:   AuthModeCloudflareAccess,
		CFVerifier: ver,
	})
	h := srv.Handler()

	// 1. Public /plugin/main.js and /install.sh MUST be disabled (404) in Cloudflare mode
	for _, p := range []string{"/plugin/main.js", "/install.sh", "/install.ps1"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s in cloudflare-access mode, got %d", p, rec.Code)
		}
	}

	// 2. Stranger not on allowlist gets 403 Forbidden even with valid CF JWT
	req := httptest.NewRequest(http.MethodGet, "/api/me/profile", nil)
	req.Header.Set(cfauth.HeaderJWTAssertion, "jwt-stranger")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-allowlisted email, got %d", rec.Code)
	}

	// 3. Alice (member) can access /api/me/profile but is FORBIDDEN (403) on /api/admin/users
	req = httptest.NewRequest(http.MethodGet, "/api/me/profile", nil)
	req.Header.Set(cfauth.HeaderJWTAssertion, "jwt-alice")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice /api/me/profile got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/admin/users", nil)
	req.Header.Set(cfauth.HeaderJWTAssertion, "jwt-alice")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member accessing /api/admin/users expected 403, got %d", rec.Code)
	}

	// 4. Admin can list users via /api/admin/users
	req = httptest.NewRequest(http.MethodGet, "/api/admin/users", nil)
	req.Header.Set(cfauth.HeaderJWTAssertion, "jwt-admin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alice@example.com") {
		t.Fatalf("admin /api/admin/users got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Alice generates 8-char high-entropy pairing code and claims a device token bound to Alice
	pairFor := func(jwt string) string {
		req := httptest.NewRequest(http.MethodPost, "/api/me/pairing-codes", strings.NewReader(`{"label":"Phone"}`))
		req.Header.Set(cfauth.HeaderJWTAssertion, jwt)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("create pairing code got %d: %s", rec.Code, rec.Body.String())
		}
		var pr struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &pr)
		if len(pr.Code) != 8 {
			t.Fatalf("expected 8-char code in cloudflare-access mode, got %q", pr.Code)
		}
		cb, _ := json.Marshal(map[string]any{"code": pr.Code[:4] + "-" + pr.Code[4:], "platform": "ios"})
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/pair/claim", bytes.NewReader(cb)))
		if rec2.Code != http.StatusOK {
			t.Fatalf("claim pairing code got %d: %s", rec2.Code, rec2.Body.String())
		}
		var cr struct {
			AuthToken string `json:"auth_token"`
		}
		_ = json.Unmarshal(rec2.Body.Bytes(), &cr)
		return cr.AuthToken
	}

	aliceTok := pairFor("jwt-alice")
	bobTok := pairFor("jwt-bob")

	// 6. REQUIRE_E2EE rejects plain vault registration, accepts aes-256-gcm vault
	req = httptest.NewRequest(http.MethodPost, "/api/vaults", strings.NewReader(`{"vault_id":"Notes"}`))
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for plain vault when REQUIRE_E2EE=true, got %d", rec.Code)
	}

	regBody := `{"vault_id":"Notes","encryption_mode":"aes-256-gcm","kdf_salt":"c2FsdA==","key_check":"deadbeef"}`
	req = httptest.NewRequest(http.MethodPost, "/api/vaults", strings.NewReader(regBody))
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice register encrypted vault got %d: %s", rec.Code, rec.Body.String())
	}

	// Alice uploads a blob; Bob must NOT see Alice's vault or blob!
	cipherBlob := []byte("encrypted-ciphertext-payload-12345")
	hash := sha256Of(cipherBlob)
	req = httptest.NewRequest(http.MethodPut, "/api/vaults/Notes/blobs/"+hash, bytes.NewReader(cipherBlob))
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice put blob got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/vaults", nil)
	req.Header.Set("Authorization", "Bearer "+bobTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "Notes") {
		t.Fatalf("bob must not see alice's Notes vault: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/vaults/Notes/blobs/"+hash, nil)
	req.Header.Set("Authorization", "Bearer "+bobTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("bob must get 404 for alice's blob, got %d", rec.Code)
	}

	// 7. Bob exceeds 128-byte quota -> 507 Insufficient Storage
	big := make([]byte, 512)
	for i := range big {
		big[i] = byte((i*37 + 11) ^ (i >> 1))
	}
	req = httptest.NewRequest(http.MethodPut, "/api/vaults/Notes/blobs/"+sha256Of(big), bytes.NewReader(big))
	req.Header.Set("Authorization", "Bearer "+bobTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 Insufficient Storage for bob quota overflow, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRateLimiterIgnoresSpoofedXForwardedFor(t *testing.T) {
	// 1. Default token mode ignores X-Forwarded-For completely and keys on RemoteAddr.
	srv, h := newTestServer(t, "real-token-value-with-enough-length")
	srv.authLimiter = newAuthFailureLimiter(2, time.Minute)

	for i, spoof := range []string{"1.1.1.1", "2.2.2.2"} {
		req := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
		req.RemoteAddr = "198.51.100.5:4321"
		req.Header.Set("X-Forwarded-For", spoof)
		req.Header.Set("Authorization", "Bearer wrong")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req.RemoteAddr = "198.51.100.5:4321"
	req.Header.Set("X-Forwarded-For", "3.3.3.3")
	req.Header.Set("Authorization", "Bearer real-token-value-with-enough-length")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("spoofing X-Forwarded-For must not bypass rate limit, got %d", rec.Code)
	}

	// 2. Cloudflare mode trusts CF-Connecting-IP and ignores spoofed X-Forwarded-For.
	r1 := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	r1.RemoteAddr = "172.18.0.2:1111"
	r1.Header.Set("X-Forwarded-For", "9.9.9.9, 203.0.113.7")
	r1.Header.Set("CF-Connecting-IP", "203.0.113.7")
	if got := resolveClientIP(r1, true, false); got != "203.0.113.7" {
		t.Fatalf("cloudflare mode expected CF-Connecting-IP 203.0.113.7, got %q", got)
	}

	// 3. Trusted proxy mode takes rightmost X-Forwarded-For entry, not spoofable leftmost.
	r2 := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	r2.RemoteAddr = "127.0.0.1:2222"
	r2.Header.Set("X-Forwarded-For", "8.8.8.8, 198.51.100.42")
	if got := resolveClientIP(r2, false, true); got != "198.51.100.42" {
		t.Fatalf("trustProxy mode expected rightmost XFF 198.51.100.42, got %q", got)
	}
}

func TestManifestIncludesBaseRevCreatedAtAndRejectsGitPath(t *testing.T) {
	const token = "super-secret-token-for-manifest-test"
	_, h := newTestServer(t, token)

	req := httptest.NewRequest(http.MethodPost, "/api/vaults", strings.NewReader(`{"vault_id":"Notes"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("register vault got %d", rec.Code)
	}

	payload := []byte("hello")
	hash := sha256Of(payload)
	req = httptest.NewRequest(http.MethodPut, "/api/vaults/Notes/blobs/"+hash, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("put blob got %d", rec.Code)
	}

	// S1: API must reject committing .git/config
	evilCommit, _ := json.Marshal(map[string]any{
		"base_rev":  0,
		"device_id": "dev-1",
		"changes": []map[string]any{
			{"path": ".git/config", "op": "upsert", "hash": hash, "size": len(payload), "mtime_ms": 1000, "is_text": true},
		},
	})
	req = httptest.NewRequest(http.MethodPost, "/api/vaults/Notes/commit", bytes.NewReader(evilCommit))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting .git/config commit, got %d: %s", rec.Code, rec.Body.String())
	}

	// Valid commit -> manifest?base_rev=1 returns base_rev_created_at matching commit created_at
	goodCommit, _ := json.Marshal(map[string]any{
		"base_rev":  0,
		"device_id": "dev-1",
		"changes": []map[string]any{
			{"path": "hello.md", "op": "upsert", "hash": hash, "size": len(payload), "mtime_ms": 1000, "is_text": true},
		},
	})
	req = httptest.NewRequest(http.MethodPost, "/api/vaults/Notes/commit", bytes.NewReader(goodCommit))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("commit got %d: %s", rec.Code, rec.Body.String())
	}
	var commitRes metastore.CommitResult
	_ = json.Unmarshal(rec.Body.Bytes(), &commitRes)

	req = httptest.NewRequest(http.MethodGet, "/api/vaults/Notes/manifest?base_rev=1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("manifest got %d: %s", rec.Code, rec.Body.String())
	}
	var m metastore.Manifest
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	if m.BaseRevCreatedAt == "" || m.BaseRevCreatedAt != commitRes.CreatedAt {
		t.Fatalf("expected base_rev_created_at=%q, got %q", commitRes.CreatedAt, m.BaseRevCreatedAt)
	}
	if m.MaxBlobBytes != 1024*1024 {
		t.Fatalf("expected manifest max_blob_bytes=%d, got %d", 1024*1024, m.MaxBlobBytes)
	}

	// Ping also reports max_blob_bytes
	req = httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ping got %d", rec.Code)
	}
	var pingRes struct {
		MaxBlobBytes int64 `json:"max_blob_bytes"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pingRes)
	if pingRes.MaxBlobBytes != 1024*1024 {
		t.Fatalf("expected ping max_blob_bytes=%d, got %d", 1024*1024, pingRes.MaxBlobBytes)
	}
}

func TestManifestKnownRevOmitsUnchangedFileList(t *testing.T) {
	const token = "super-secret-token-for-known-rev-test"
	_, h := newTestServer(t, token)

	do := func(method, target string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s got %d: %s", method, target, rec.Code, rec.Body.String())
		}
		return rec
	}
	commit := func(baseRev int, path, content string) {
		t.Helper()
		payload := []byte(content)
		hash := sha256Of(payload)
		do(http.MethodPut, "/api/vaults/Notes/blobs/"+hash, payload)
		body, _ := json.Marshal(map[string]any{
			"base_rev":  baseRev,
			"device_id": "dev-1",
			"changes": []map[string]any{
				{"path": path, "op": "upsert", "hash": hash, "size": len(payload), "mtime_ms": 1000, "is_text": true},
			},
		})
		do(http.MethodPost, "/api/vaults/Notes/commit", body)
	}
	manifest := func(query string) (metastore.Manifest, string) {
		t.Helper()
		rec := do(http.MethodGet, "/api/vaults/Notes/manifest"+query, nil)
		var m metastore.Manifest
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatalf("decode manifest: %v", err)
		}
		return m, rec.Body.String()
	}

	do(http.MethodPost, "/api/vaults", []byte(`{"vault_id":"Notes"}`))
	commit(0, "a.md", "first")

	// Same revision: no file list, but every field the client's safety checks rely on is still there.
	full, _ := manifest("?base_rev=1")
	m, raw := manifest("?base_rev=1&known_rev=1")
	if !m.Unchanged || len(m.Files) != 0 || !strings.Contains(raw, `"files":[]`) {
		t.Fatalf("expected an unchanged manifest with an empty files array, got %s", raw)
	}
	if m.Rev != 1 || m.VaultUID == "" || m.VaultUID != full.VaultUID || m.EncryptionMode != full.EncryptionMode ||
		m.BaseRevCreatedAt == "" || m.BaseRevCreatedAt != full.BaseRevCreatedAt || m.MaxBlobBytes != full.MaxBlobBytes {
		t.Fatalf("unchanged manifest lost metadata: got %+v, want metadata of %+v", m, full)
	}

	// No hint, or an unusable one: always the full list.
	for _, query := range []string{"", "?known_rev=", "?known_rev=0", "?known_rev=-1", "?known_rev=abc", "?known_rev=2"} {
		if m, raw := manifest(query); m.Unchanged || len(m.Files) != 1 {
			t.Fatalf("manifest%s: expected the full list, got %s", query, raw)
		}
	}

	// A new revision makes the old hint stale.
	commit(1, "b.md", "second")
	if m, raw := manifest("?base_rev=1&known_rev=1"); m.Unchanged || m.Rev != 2 || len(m.Files) != 2 {
		t.Fatalf("expected the full list at rev 2, got %s", raw)
	}
}

func TestWaitForChangeEndpoint(t *testing.T) {
	const token = "super-secret-token-for-long-poll-test"
	_, h := newTestServer(t, token)

	get := func(target, bearer string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}

	req := httptest.NewRequest(http.MethodPost, "/api/vaults", strings.NewReader(`{"vault_id":"Notes"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("register vault got %d", rec.Code)
	}

	if code, body := get("/api/vaults/Notes/manifest", token); code != http.StatusOK || body["long_poll_seconds"] != float64(25) {
		t.Fatalf("manifest does not advertise long polling: %d %v", code, body)
	}
	if code, body := get("/api/vaults/Notes/changes?known_rev=0&wait=0", token); code != http.StatusOK || body["rev"] != float64(0) || body["changed"] != false {
		t.Fatalf("unchanged vault: got %d %v", code, body)
	}
	if code, body := get("/api/vaults/Notes/changes?known_rev=3", token); code != http.StatusOK || body["rev"] != float64(0) || body["changed"] != true {
		t.Fatalf("different revision must be answered at once: got %d %v", code, body)
	}
	for target, want := range map[string]int{
		"/api/vaults/Notes/changes":                     http.StatusBadRequest,
		"/api/vaults/Notes/changes?known_rev=-1":        http.StatusBadRequest,
		"/api/vaults/Notes/changes?known_rev=0&wait=-1": http.StatusBadRequest,
		"/api/vaults/Missing/changes?known_rev=0":       http.StatusNotFound,
	} {
		if code, body := get(target, token); code != want {
			t.Fatalf("%s: got %d %v, want %d", target, code, body, want)
		}
	}
	if code, _ := get("/api/vaults/Notes/changes?known_rev=0&wait=0", ""); code != http.StatusUnauthorized {
		t.Fatalf("missing token: got %d, want 401", code)
	}
}
