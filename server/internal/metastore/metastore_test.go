package metastore

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMetaStoreCommitSnapshotsAndConflict(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sync.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	// Unregistered vault manifest returns ErrNotFound
	if _, err := store.GetManifest(ctx, "default"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unregistered vault, got %v", err)
	}

	// Explicitly register vault
	if _, _, err := store.RegisterVault(ctx, "default", "uid-1"); err != nil {
		t.Fatalf("RegisterVault failed: %v", err)
	}

	// Empty vault manifest
	m0, err := store.GetManifest(ctx, "default")
	if err != nil {
		t.Fatalf("GetManifest failed: %v", err)
	}
	if m0.Rev != 0 || len(m0.Files) != 0 || m0.VaultUID != "uid-1" {
		t.Fatalf("expected empty rev 0 uid-1, got rev=%d files=%d uid=%q", m0.Rev, len(m0.Files), m0.VaultUID)
	}

	// Rev 1: add two files
	res1, err := store.Commit(ctx, CommitInput{
		VaultID:  "default",
		BaseRev:  0,
		DeviceID: "win-1",
		Message:  "initial",
		Changes: []Change{
			{Path: "a.md", Op: "upsert", Hash: "1111", Size: 10, MtimeMs: 1000, Encryption: "none", IsText: true},
			{Path: "b.md", Op: "upsert", Hash: "2222", Size: 20, MtimeMs: 1001, Encryption: "none", IsText: true},
		},
	})
	if err != nil {
		t.Fatalf("Commit rev 1 failed: %v", err)
	}
	if res1.Rev != 1 {
		t.Fatalf("expected rev 1, got %d", res1.Rev)
	}

	// Optimistic lock conflict: stale base_rev=0 should fail with ConflictError
	_, err = store.Commit(ctx, CommitInput{
		VaultID:  "default",
		BaseRev:  0,
		DeviceID: "android-1",
		Changes:  []Change{{Path: "c.md", Op: "upsert", Hash: "3333", Size: 5, MtimeMs: 1002, IsText: true}},
	})
	var conflictErr *ConflictError
	if !errors.As(err, &conflictErr) {
		t.Fatalf("expected ConflictError, got %v", err)
	}
	if conflictErr.LatestRev != 1 || conflictErr.BaseRev != 0 {
		t.Fatalf("unexpected conflict details: %+v", conflictErr)
	}

	// Rev 2: modify a.md and delete b.md
	res2, err := store.Commit(ctx, CommitInput{
		VaultID:  "default",
		BaseRev:  1,
		DeviceID: "android-1",
		Message:  "update a delete b",
		Changes: []Change{
			{Path: "a.md", Op: "upsert", Hash: "1111v2", Size: 15, MtimeMs: 2000, Encryption: "none", IsText: true},
			{Path: "b.md", Op: "delete", MtimeMs: 2001, IsText: true},
		},
	})
	if err != nil || res2.Rev != 2 {
		t.Fatalf("Commit rev 2 failed: rev=%v err=%v", res2, err)
	}

	// Current manifest should have a.md (active) and b.md (tombstone deleted=true)
	m2, err := store.GetManifest(ctx, "default")
	if err != nil {
		t.Fatalf("GetManifest rev 2 failed: %v", err)
	}
	if m2.Rev != 2 || len(m2.Files) != 2 {
		t.Fatalf("unexpected manifest: rev=%d files=%d", m2.Rev, len(m2.Files))
	}
	if m2.Files[0].Path != "a.md" || m2.Files[0].Hash != "1111v2" || m2.Files[0].Deleted {
		t.Fatalf("unexpected a.md: %+v", m2.Files[0])
	}
	if m2.Files[1].Path != "b.md" || !m2.Files[1].Deleted {
		t.Fatalf("unexpected b.md tombstone: %+v", m2.Files[1])
	}

	// Historical snapshot at rev 1 should still contain both original a.md and b.md!
	snap1, err := store.GetRevisionSnapshot(ctx, "default", 1)
	if err != nil {
		t.Fatalf("GetRevisionSnapshot(1) failed: %v", err)
	}
	if len(snap1.Files) != 2 || snap1.Files[0].Hash != "1111" || snap1.Files[1].Hash != "2222" {
		t.Fatalf("unexpected rev 1 snapshot: %+v", snap1.Files)
	}

	// Historical snapshot at rev 2 should only have a.md (v2)
	snap2, err := store.GetRevisionSnapshot(ctx, "default", 2)
	if err != nil {
		t.Fatalf("GetRevisionSnapshot(2) failed: %v", err)
	}
	if len(snap2.Files) != 1 || snap2.Files[0].Hash != "1111v2" || !snap2.Files[0].ChangedInRev {
		t.Fatalf("unexpected rev 2 snapshot: %+v", snap2.Files)
	}

	// File history for a.md should have 2 entries (rev 2 then rev 1)
	hist, err := store.GetFileHistory(ctx, "default", "a.md", 10)
	if err != nil {
		t.Fatalf("GetFileHistory failed: %v", err)
	}
	if len(hist) != 2 || hist[0].Rev != 2 || hist[1].Rev != 1 {
		t.Fatalf("unexpected history: %+v", hist)
	}

	// Disconnect vault: sync state cleared, returns ErrVaultDisconnected, 30-day purge window set
	disc, err := store.DisconnectVault(ctx, "default", 30*24*time.Hour)
	if err != nil || disc.Status != "disconnected" || disc.PurgeAfter == "" {
		t.Fatalf("DisconnectVault failed: disc=%+v err=%v", disc, err)
	}
	if _, err := store.GetManifest(ctx, "default"); !errors.Is(err, ErrVaultDisconnected) {
		t.Fatalf("expected ErrVaultDisconnected after disconnect, got %v", err)
	}
	activeOnly, err := store.ListVaults(ctx, false)
	if err != nil || len(activeOnly) != 0 {
		t.Fatalf("disconnected vault should not appear in active list: %+v", activeOnly)
	}
	allVaults, err := store.ListVaults(ctx, true)
	if err != nil || len(allVaults) != 1 || allVaults[0].Status != "disconnected" {
		t.Fatalf("expected disconnected vault in admin list: %+v", allVaults)
	}

	// Reactivate within 30 days should resume cleanly with a fresh vault_uid
	reReg, resumed, err := store.RegisterVault(ctx, "default", "uid-2")
	if err != nil || !resumed || reReg.VaultUID != "uid-2" {
		t.Fatalf("expected resumed vault with uid-2: summary=%+v resumed=%v err=%v", reReg, resumed, err)
	}

	// Revoked device auto-purge after 3 days
	if _, err := store.CreateDevice(ctx, "dev-active", "Laptop", "win", "hash-a"); err != nil {
		t.Fatalf("CreateDevice active: %v", err)
	}
	if _, err := store.CreateDevice(ctx, "dev-old", "Old Phone", "ios", "hash-b"); err != nil {
		t.Fatalf("CreateDevice old: %v", err)
	}
	if err := store.RevokeDevice(ctx, "dev-old"); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}

	// Within 3 days -> not purged yet
	if n, err := store.PurgeExpiredRevokedDevices(ctx, time.Now().Add(-3*24*time.Hour)); err != nil || n != 0 {
		t.Fatalf("should not purge freshly revoked device: n=%d err=%v", n, err)
	}
	// After 3 days -> purged cleanly, active device kept
	if n, err := store.PurgeExpiredRevokedDevices(ctx, time.Now().Add(4*24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("expected 1 purged revoked device: n=%d err=%v", n, err)
	}
	devs, err := store.ListDevices(ctx)
	if err != nil || len(devs) != 1 || devs[0].ID != "dev-active" {
		t.Fatalf("expected only dev-active remaining, got %+v err=%v", devs, err)
	}
}

func TestMetaStoreV1ToV2MigrationAndBackup(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Create a genuine legacy v1 SQLite database before opening with v2 metastore.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	legacySQL := `
CREATE TABLE vaults (
	vault_id TEXT PRIMARY KEY,
	vault_uid TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'active',
	latest_rev INTEGER NOT NULL DEFAULT 0,
	updated_at TEXT NOT NULL,
	disconnected_at TEXT NOT NULL DEFAULT '',
	purge_after TEXT NOT NULL DEFAULT ''
);
CREATE TABLE revisions (
	vault_id TEXT NOT NULL,
	rev INTEGER NOT NULL,
	device_id TEXT NOT NULL,
	message TEXT NOT NULL DEFAULT '',
	change_count INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	PRIMARY KEY (vault_id, rev)
);
CREATE TABLE revision_changes (
	vault_id TEXT NOT NULL,
	rev INTEGER NOT NULL,
	path TEXT NOT NULL,
	op TEXT NOT NULL,
	hash TEXT NOT NULL DEFAULT '',
	size INTEGER NOT NULL DEFAULT 0,
	mtime_ms INTEGER NOT NULL DEFAULT 0,
	encryption TEXT NOT NULL DEFAULT 'none',
	is_text INTEGER NOT NULL DEFAULT 1,
	PRIMARY KEY (vault_id, rev, path)
);
CREATE TABLE current_files (
	vault_id TEXT NOT NULL,
	path TEXT NOT NULL,
	hash TEXT NOT NULL DEFAULT '',
	size INTEGER NOT NULL DEFAULT 0,
	mtime_ms INTEGER NOT NULL DEFAULT 0,
	deleted INTEGER NOT NULL DEFAULT 0,
	encryption TEXT NOT NULL DEFAULT 'none',
	is_text INTEGER NOT NULL DEFAULT 1,
	updated_rev INTEGER NOT NULL,
	PRIMARY KEY (vault_id, path)
);
CREATE TABLE devices (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	platform TEXT NOT NULL DEFAULT '',
	token_hash TEXT NOT NULL UNIQUE,
	created_at TEXT NOT NULL,
	last_seen_at TEXT NOT NULL,
	revoked INTEGER NOT NULL DEFAULT 0,
	revoked_at TEXT NOT NULL DEFAULT ''
);
INSERT INTO vaults VALUES ('MyVault', 'uid-legacy', 'active', 1, '2026-01-01T00:00:00Z', '', '');
INSERT INTO revisions VALUES ('MyVault', 1, 'laptop-1', 'init', 1, '2026-01-01T00:00:00Z');
INSERT INTO revision_changes VALUES ('MyVault', 1, 'hello.md', 'upsert', 'abcd', 42, 1000, 'none', 1);
INSERT INTO current_files VALUES ('MyVault', 'hello.md', 'abcd', 42, 1000, 0, 'none', 1, 1);
INSERT INTO devices VALUES ('laptop-1', 'Laptop', 'win', 'tokhash-1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0, '');
`
	if _, err := rawDB.Exec(legacySQL); err != nil {
		t.Fatalf("seed legacy v1 db: %v", err)
	}
	_ = rawDB.Close()

	// Open with v2 metastore -> should auto-backup & migrate seamlessly
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v2 on legacy db failed: %v", err)
	}
	defer store.Close()

	if _, err := os.Stat(dbPath + ".pre-v2.bak"); err != nil {
		t.Fatalf("expected pre-v2 backup file to exist: %v", err)
	}

	m, err := store.GetManifest(ctx, "MyVault")
	if err != nil || m.VaultUID != "uid-legacy" || m.Rev != 1 || len(m.Files) != 1 || m.Files[0].Path != "hello.md" {
		t.Fatalf("legacy vault data mismatch after migration: %+v err=%v", m, err)
	}

	// Rebind default admin email via MigrateDefaultOwnerEmail
	if err := store.MigrateDefaultOwnerEmail(ctx, "owner@example.com"); err != nil {
		t.Fatalf("MigrateDefaultOwnerEmail: %v", err)
	}
	u, err := store.GetUserByEmail(ctx, "owner@example.com")
	if err != nil || u.ID != DefaultOwnerID || u.Role != "admin" {
		t.Fatalf("expected default owner rebound to owner@example.com: %+v err=%v", u, err)
	}

	dev, err := store.AuthenticateDevice(ctx, "tokhash-1")
	if err != nil || dev.OwnerUserID != DefaultOwnerID || dev.OwnerEmail != "owner@example.com" {
		t.Fatalf("legacy device should authenticate under migrated owner: %+v err=%v", dev, err)
	}
}
