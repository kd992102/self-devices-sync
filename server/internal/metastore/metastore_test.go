package metastore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestMetaStoreCommitSnapshotsAndConflict(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sync.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	// Empty vault manifest
	m0, err := store.GetManifest(ctx, "default")
	if err != nil {
		t.Fatalf("GetManifest failed: %v", err)
	}
	if m0.Rev != 0 || len(m0.Files) != 0 {
		t.Fatalf("expected empty rev 0, got rev=%d files=%d", m0.Rev, len(m0.Files))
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
}
