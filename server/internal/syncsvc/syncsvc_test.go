package syncsvc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"obsidian-sync-server/internal/blobstore"
	"obsidian-sync-server/internal/metastore"
)

type spyHook struct {
	events  []CommitEvent
	deleted []string
}

func (s *spyHook) OnCommit(ev CommitEvent) {
	s.events = append(s.events, ev)
}

func (s *spyHook) OnDeleteVault(ownerUserID, vaultID string) {
	s.deleted = append(s.deleted, ownerUserID+":"+vaultID)
}

func TestSyncServiceValidationAndHook(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()

	bs, err := blobstore.New(filepath.Join(root, "blobs"), 1024*1024)
	if err != nil {
		t.Fatalf("blobstore.New: %v", err)
	}
	ms, err := metastore.Open(filepath.Join(root, "sync.db"))
	if err != nil {
		t.Fatalf("metastore.Open: %v", err)
	}
	defer ms.Close()

	hook := &spyHook{}
	svc := New(bs, ms, hook)

	// Validate Vault ID rules (allow friendly folder names, reject traversal/separators)
	for _, good := range []string{"default", "S", "Work Notes", "我的筆記", "Vault-2026_v1"} {
		if !ValidateVaultID(good) {
			t.Fatalf("expected valid vault id for %q", good)
		}
	}
	for _, bad := range []string{"", "../evil", ".hidden", "a/b", `a\b`, " leading", "trailing "} {
		if ValidateVaultID(bad) {
			t.Fatalf("expected invalid vault id for %q", bad)
		}
	}

	// Reject path traversal and .git metadata paths (case-insensitive, including nested)
	for _, bad := range []string{
		"../etc/passwd",
		"/abs/path.md",
		"a/../b.md",
		`win\path.md`,
		"",
		".git",
		".git/config",
		".GIT/config",
		"sub/.git/config",
		".git/hooks/pre-commit",
	} {
		if err := ValidatePath(bad); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath for %q, got %v", bad, err)
		}
	}

	// Reject commit referencing missing blob
	payload := []byte("hello sync")
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])

	_, err = svc.Commit(ctx, metastore.CommitInput{
		VaultID:  "default",
		BaseRev:  0,
		DeviceID: "dev-1",
		Changes:  []metastore.Change{{Path: "note.md", Op: "upsert", Hash: hash, Size: int64(len(payload)), IsText: true}},
	})
	if !errors.Is(err, ErrMissingBlob) {
		t.Fatalf("expected ErrMissingBlob, got %v", err)
	}

	// FindMissingBlobs should report hash missing
	missing, err := svc.FindMissingBlobs([]string{hash, hash})
	if err != nil || len(missing) != 1 || missing[0] != hash {
		t.Fatalf("unexpected FindMissingBlobs: %v %v", missing, err)
	}

	// Upload blob, register vault, then commit
	if _, _, err := svc.PutBlob(hash, bytes.NewReader(payload)); err != nil {
		t.Fatalf("PutBlob: %v", err)
	}
	if _, _, err := svc.RegisterVault(ctx, "default"); err != nil {
		t.Fatalf("RegisterVault: %v", err)
	}

	res, err := svc.Commit(ctx, metastore.CommitInput{
		VaultID:  "default",
		BaseRev:  0,
		DeviceID: "dev-1",
		Message:  "first",
		Changes:  []metastore.Change{{Path: "note.md", Op: "upsert", Hash: hash, Size: int64(len(payload)), IsText: true}},
	})
	if err != nil || res.Rev != 1 {
		t.Fatalf("Commit failed: res=%+v err=%v", res, err)
	}
	if len(hook.events) != 1 || hook.events[0].Rev != 1 {
		t.Fatalf("expected PostCommitHook to receive rev 1, got %+v", hook.events)
	}

	vaults, err := svc.ListVaults(ctx, false)
	if err != nil || len(vaults) != 1 || vaults[0].VaultID != "default" || vaults[0].FileCount != 1 || vaults[0].LastDeviceID != "dev-1" {
		t.Fatalf("unexpected ListVaults: %+v err=%v", vaults, err)
	}

	// Disconnect retains git mirror (hook.deleted stays 0) until expiry or explicit purge
	if _, err := svc.DisconnectVault(ctx, "default", 30*24*time.Hour); err != nil {
		t.Fatalf("DisconnectVault failed: %v", err)
	}
	if len(hook.deleted) != 0 {
		t.Fatalf("DisconnectVault must retain git mirror for 30 days, got deleted=%+v", hook.deleted)
	}

	// Simulate 31 days passing -> automatic expiry purge removes DB record + Git mirror
	purged, err := svc.PurgeExpiredDisconnectedVaults(ctx, time.Now().Add(31*24*time.Hour))
	if err != nil || purged != 1 {
		t.Fatalf("expected 1 purged expired vault, got purged=%d err=%v", purged, err)
	}
	if len(hook.deleted) != 1 || hook.deleted[0] != "default:default" {
		t.Fatalf("expected OnDeleteVault hook on purge, got %+v", hook.deleted)
	}
}

func TestMultiTenantIsolationQuotaAndRequireE2EE(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()

	bs, err := blobstore.New(filepath.Join(root, "blobs"), 1024*1024)
	if err != nil {
		t.Fatalf("blobstore.New: %v", err)
	}
	ms, err := metastore.Open(filepath.Join(root, "sync.db"))
	if err != nil {
		t.Fatalf("metastore.Open: %v", err)
	}
	defer ms.Close()

	svc := New(bs, ms, nil)

	alice, err := svc.CreateUser(ctx, "alice@example.com", "Alice", "member", 256)
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	bob, err := svc.CreateUser(ctx, "bob@example.com", "Bob", "member", 1024*1024)
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}

	// Both Alice and Bob can register a vault with the same name "Notes" independently
	if _, _, err := svc.RegisterVaultForUser(ctx, alice.ID, "Notes", metastore.RegisterVaultOptions{}); err != nil {
		t.Fatalf("RegisterVault alice: %v", err)
	}
	if _, _, err := svc.RegisterVaultForUser(ctx, bob.ID, "Notes", metastore.RegisterVaultOptions{}); err != nil {
		t.Fatalf("RegisterVault bob: %v", err)
	}

	// Upload blob for Bob; Alice must NOT see it (no cross-tenant existence oracle!)
	payload := []byte("bob secret note content")
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])

	if _, _, err := svc.PutBlobForUser(ctx, bob.ID, hash, bytes.NewReader(payload)); err != nil {
		t.Fatalf("PutBlob bob: %v", err)
	}
	missingForAlice, err := svc.FindMissingBlobsForUser(alice.ID, []string{hash})
	if err != nil || len(missingForAlice) != 1 {
		t.Fatalf("alice must not see bob's blob: missing=%v err=%v", missingForAlice, err)
	}
	if _, err := svc.OpenBlobForUser(alice.ID, hash); !errors.Is(err, blobstore.ErrNotFound) {
		t.Fatalf("alice must not read bob's blob: got %v", err)
	}

	// Commit Bob's vault; Alice's "Notes" vault remains at rev 0
	if _, err := svc.Commit(ctx, metastore.CommitInput{
		OwnerUserID: bob.ID,
		VaultID:     "Notes",
		BaseRev:     0,
		DeviceID:    "bob-dev",
		Changes:     []metastore.Change{{Path: "secret.md", Op: "upsert", Hash: hash, Size: int64(len(payload)), IsText: true}},
	}); err != nil {
		t.Fatalf("Commit bob: %v", err)
	}
	aliceManifest, err := svc.GetManifestForUser(ctx, alice.ID, "Notes")
	if err != nil || aliceManifest.Rev != 0 || len(aliceManifest.Files) != 0 {
		t.Fatalf("alice manifest should be isolated: %+v err=%v", aliceManifest, err)
	}

	// Quota enforcement: Alice has 256-byte quota; incompressible random-like payload > 256 bytes gzipped must fail
	big := make([]byte, 1024)
	for i := range big {
		big[i] = byte((i*73 + 19) ^ (i >> 2))
	}
	bigSum := sha256.Sum256(big)
	bigHash := hex.EncodeToString(bigSum[:])
	if _, _, err := svc.PutBlobForUser(ctx, alice.ID, bigHash, bytes.NewReader(big)); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded for alice, got %v", err)
	}

	// REQUIRE_E2EE policy enforcement
	svc.SetRequireE2EE(true)
	if _, _, err := svc.RegisterVaultForUser(ctx, bob.ID, "PlainVault", metastore.RegisterVaultOptions{EncryptionMode: "none"}); !errors.Is(err, ErrEncryptionRequired) {
		t.Fatalf("expected ErrEncryptionRequired for plain vault, got %v", err)
	}
	encVault, _, err := svc.RegisterVaultForUser(ctx, bob.ID, "EncryptedVault", metastore.RegisterVaultOptions{
		EncryptionMode: "aes-256-gcm",
		KDFSalt:        "c2FsdDEyMzQ1Njc4OTAxMjM0NTY=",
		KeyCheck:       "abcdef0123456789",
	})
	if err != nil || encVault.EncryptionMode != "aes-256-gcm" {
		t.Fatalf("expected encrypted vault registration to succeed: %+v err=%v", encVault, err)
	}
	if _, err := svc.Commit(ctx, metastore.CommitInput{
		OwnerUserID: bob.ID,
		VaultID:     "EncryptedVault",
		BaseRev:     0,
		DeviceID:    "bob-dev",
		Changes:     []metastore.Change{{Path: "plain.md", Op: "upsert", Hash: hash, Size: int64(len(payload)), Encryption: "none", IsText: true}},
	}); !errors.Is(err, ErrEncryptionRequired) {
		t.Fatalf("expected ErrEncryptionRequired on unencrypted upsert, got %v", err)
	}
}
