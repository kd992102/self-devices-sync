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

	// Dry run GC reports 1 orphan without deleting
	req = httptest.NewRequest(http.MethodPost, "/api/admin/gc?dry_run=true", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("gc dry_run got %d", rec.Code)
	}
	var report syncsvc.GCReport
	_ = json.Unmarshal(rec.Body.Bytes(), &report)
	if !report.DryRun || report.Deleted != 1 {
		t.Fatalf("unexpected dry_run gc report: %+v", report)
	}

	// Real GC deletes the orphan blob
	req = httptest.NewRequest(http.MethodPost, "/api/admin/gc", nil)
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
