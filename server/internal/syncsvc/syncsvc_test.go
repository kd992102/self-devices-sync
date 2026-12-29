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

func (s *spyHook) OnDeleteVault(vaultID string) {
	s.deleted = append(s.deleted, vaultID)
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

	// Reject path traversal
	for _, bad := range []string{"../etc/passwd", "/abs/path.md", "a/../b.md", `win\path.md`, ""} {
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
	if len(hook.deleted) != 1 || hook.deleted[0] != "default" {
		t.Fatalf("expected OnDeleteVault hook on purge, got %+v", hook.deleted)
	}
}
