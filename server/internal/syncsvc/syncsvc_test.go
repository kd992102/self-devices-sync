package syncsvc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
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

func TestGCGracePeriodTouchAndConcurrency(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	blobDir := filepath.Join(root, "blobs")

	bs, err := blobstore.New(blobDir, 1024*1024)
	if err != nil {
		t.Fatalf("blobstore.New: %v", err)
	}
	ms, err := metastore.Open(filepath.Join(root, "sync.db"))
	if err != nil {
		t.Fatalf("metastore.Open: %v", err)
	}
	defer ms.Close()

	svc := New(bs, ms, nil)
	if _, _, err := svc.RegisterVault(ctx, "Notes"); err != nil {
		t.Fatalf("RegisterVault: %v", err)
	}

	// 1. Freshly uploaded uncommitted blob is protected by 24h grace period
	fresh := []byte("fresh-uncommitted-blob")
	freshSum := sha256.Sum256(fresh)
	freshHash := hex.EncodeToString(freshSum[:])
	if _, _, err := svc.PutBlob(freshHash, bytes.NewReader(fresh)); err != nil {
		t.Fatalf("PutBlob fresh: %v", err)
	}

	rep, err := svc.GarbageCollectBlobs(ctx, false)
	if err != nil {
		t.Fatalf("GarbageCollectBlobs: %v", err)
	}
	if rep.Deleted != 0 || rep.SkippedRecent != 1 {
		t.Fatalf("expected fresh blob to be skipped by grace period, got %+v", rep)
	}

	// 2. Backdate two unreferenced blobs past 24h; touch one via FindMissingBlobs -> only the untouched one is deleted
	old := []byte("old-orphan-blob")
	oldSum := sha256.Sum256(old)
	oldHash := hex.EncodeToString(oldSum[:])
	if _, _, err := svc.PutBlob(oldHash, bytes.NewReader(old)); err != nil {
		t.Fatalf("PutBlob old: %v", err)
	}
	past := time.Now().Add(-48 * time.Hour)
	for _, h := range []string{freshHash, oldHash} {
		p := filepath.Join(blobDir, h[0:2], h[2:4], h+".gz")
		if err := os.Chtimes(p, past, past); err != nil {
			t.Fatalf("Chtimes %s: %v", h, err)
		}
	}

	missing, err := svc.FindMissingBlobs([]string{freshHash})
	if err != nil || len(missing) != 0 {
		t.Fatalf("FindMissingBlobs expected 0 missing, got %v err=%v", missing, err)
	}

	rep, err = svc.GarbageCollectBlobs(ctx, false)
	if err != nil {
		t.Fatalf("GarbageCollectBlobs after touch: %v", err)
	}
	if rep.Deleted != 1 || rep.SkippedRecent != 1 {
		t.Fatalf("expected 1 deleted (old) and 1 skipped (touched fresh), got %+v", rep)
	}
	if !bs.Has(freshHash) || bs.Has(oldHash) {
		t.Fatalf("unexpected blob presence: fresh=%v old=%v", bs.Has(freshHash), bs.Has(oldHash))
	}

	// 3. Concurrent PutBlob + Commit + forced GC under -race must NEVER delete a committed blob
	const workers = 12
	committedHashes := make([]string, workers)
	var wg sync.WaitGroup
	var commitMu sync.Mutex
	var rev int64

	// Background GC loop
	stopGC := make(chan struct{})
	var gcWG sync.WaitGroup
	gcWG.Add(1)
	go func() {
		defer gcWG.Done()
		for {
			select {
			case <-stopGC:
				return
			default:
				_, _ = svc.GarbageCollectBlobsWithOptions(ctx, false, false)
				time.Sleep(time.Millisecond)
			}
		}
	}()

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			data := []byte(fmt.Sprintf("concurrent-note-%d-%d", idx, time.Now().UnixNano()))
			sum := sha256.Sum256(data)
			h := hex.EncodeToString(sum[:])
			if _, _, err := svc.PutBlob(h, bytes.NewReader(data)); err != nil {
				t.Errorf("PutBlob %d: %v", idx, err)
				return
			}
			commitMu.Lock()
			res, err := svc.Commit(ctx, metastore.CommitInput{
				VaultID:  "Notes",
				BaseRev:  rev,
				DeviceID: "race-dev",
				Changes: []metastore.Change{
					{Path: fmt.Sprintf("note-%d.md", idx), Op: "upsert", Hash: h, Size: int64(len(data)), IsText: true},
				},
			})
			if err != nil {
				commitMu.Unlock()
				t.Errorf("Commit %d: %v", idx, err)
				return
			}
			rev = res.Rev
			committedHashes[idx] = h
			commitMu.Unlock()
		}(i)
	}
	wg.Wait()
	close(stopGC)
	gcWG.Wait()

	// Final forced GC must keep every committed blob intact
	if _, err := svc.GarbageCollectBlobsWithOptions(ctx, false, true); err != nil {
		t.Fatalf("final forced GC: %v", err)
	}
	for i, h := range committedHashes {
		if h == "" || !bs.Has(h) {
			t.Fatalf("committed blob %d (%s) missing after concurrent GC", i, h)
		}
	}
}

func TestConcurrentUploadsRespectCachedQuota(t *testing.T) {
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
	// Quota allows ~2 incompressible 512B blobs (~1050 bytes total) but not 10
	u, err := svc.CreateUser(ctx, "quota@example.com", "Quota User", "member", 1200)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	succeeded := 0
	quotaErrors := 0

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			buf := make([]byte, 512)
			for j := range buf {
				buf[j] = byte((j*97 + idx*31 + 13) ^ (j >> 1))
			}
			sum := sha256.Sum256(buf)
			h := hex.EncodeToString(sum[:])
			_, _, err := svc.PutBlobForUser(ctx, u.ID, h, bytes.NewReader(buf))
			mu.Lock()
			if err == nil {
				succeeded++
			} else if errors.Is(err, ErrQuotaExceeded) {
				quotaErrors++
			} else {
				t.Errorf("unexpected error on upload %d: %v", idx, err)
			}
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	diskUsed, err := bs.UserDiskBytes(u.ID)
	if err != nil {
		t.Fatalf("UserDiskBytes: %v", err)
	}
	if diskUsed > u.QuotaBytes {
		t.Fatalf("cached quota allowed overshoot: diskUsed=%d > quota=%d (succeeded=%d, quotaErrors=%d)", diskUsed, u.QuotaBytes, succeeded, quotaErrors)
	}
	if succeeded == 0 || quotaErrors == 0 {
		t.Fatalf("expected some uploads to succeed and some to hit quota, got succeeded=%d quotaErrors=%d", succeeded, quotaErrors)
	}
}

// blockingReader signals its first Read and then blocks until released.
type blockingReader struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	data    *bytes.Reader
}

func (b *blockingReader) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return b.data.Read(p)
}

func TestStalledUploadDoesNotBlockGCOrOtherUploads(t *testing.T) {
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

	hashOf := func(b []byte) string {
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}

	slow := []byte("slow upload")
	reader := &blockingReader{
		started: make(chan struct{}),
		release: make(chan struct{}),
		data:    bytes.NewReader(slow),
	}
	slowDone := make(chan error, 1)
	go func() {
		_, _, err := svc.PutBlob(hashOf(slow), reader)
		slowDone <- err
	}()
	<-reader.started

	othersDone := make(chan error, 1)
	go func() {
		if _, err := svc.GarbageCollectBlobsWithOptions(ctx, false, true); err != nil {
			othersDone <- err
			return
		}
		fast := []byte("fast upload")
		_, _, err := svc.PutBlob(hashOf(fast), bytes.NewReader(fast))
		othersDone <- err
	}()

	select {
	case err := <-othersDone:
		if err != nil {
			t.Errorf("GC or second upload failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("GC and other uploads are blocked by a stalled upload")
	}

	close(reader.release)
	if err := <-slowDone; err != nil {
		t.Fatalf("slow upload: %v", err)
	}
	if !bs.Has(hashOf(slow)) {
		t.Fatal("slow upload was not stored")
	}
}

func TestGCDuringUploadDoesNotDoubleCountQuota(t *testing.T) {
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

	// The quota fits the ~800B upload once, but not twice.
	u, err := svc.CreateUser(ctx, "new@example.com", "New User", "member", 1500)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Incompressible payload, so its size on disk stays above half of the quota.
	var payload []byte
	block := sha256.Sum256([]byte("seed"))
	for len(payload) < 800 {
		payload = append(payload, block[:]...)
		block = sha256.Sum256(block[:])
	}
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])

	reader := &blockingReader{
		started: make(chan struct{}),
		release: make(chan struct{}),
		data:    bytes.NewReader(payload),
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := svc.PutBlobForUser(ctx, u.ID, hash, reader)
		done <- err
	}()
	<-reader.started

	// The user has no blobs yet, so this GC drops them from the usage cache mid-upload.
	_, gcErr := svc.GarbageCollectBlobs(ctx, false)
	close(reader.release)
	if gcErr != nil {
		t.Fatalf("GarbageCollectBlobs: %v", gcErr)
	}
	if err := <-done; err != nil {
		t.Fatalf("upload within quota was rejected: %v", err)
	}

	onDisk, err := bs.UserDiskBytes(u.ID)
	if err != nil {
		t.Fatalf("UserDiskBytes: %v", err)
	}
	svc.quotaMu.Lock()
	cached := svc.userDiskBytes[u.ID]
	svc.quotaMu.Unlock()
	if onDisk*2 <= u.QuotaBytes {
		t.Fatalf("test payload too small to detect double counting: onDisk=%d", onDisk)
	}
	if cached != onDisk {
		t.Fatalf("cached usage = %d, want %d (bytes on disk)", cached, onDisk)
	}
}

type waitResult struct {
	rev int64
	err error
}

func newWaitTestService(t *testing.T) *Service {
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
	return New(bs, ms, nil)
}

func registerWaitTestVault(t *testing.T, svc *Service, owner string) {
	t.Helper()
	if _, _, err := svc.RegisterVaultForUser(context.Background(), owner, "Notes", metastore.RegisterVaultOptions{}); err != nil {
		t.Fatalf("RegisterVaultForUser: %v", err)
	}
}

func commitWaitTestFile(t *testing.T, svc *Service, owner string, baseRev int64) {
	t.Helper()
	payload := []byte("content")
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])
	if _, _, err := svc.PutBlobForUser(context.Background(), owner, hash, bytes.NewReader(payload)); err != nil {
		t.Fatalf("PutBlobForUser: %v", err)
	}
	if _, err := svc.Commit(context.Background(), metastore.CommitInput{
		OwnerUserID: owner,
		VaultID:     "Notes",
		BaseRev:     baseRev,
		DeviceID:    "dev-1",
		Changes:     []metastore.Change{{Path: "a.md", Op: "upsert", Hash: hash, Size: int64(len(payload)), MtimeMs: 1000, IsText: true}},
	}); err != nil {
		t.Fatalf("Commit: %v", err)
	}
}

// startWait begins a wait and returns once it is registered with the hub.
func startWait(t *testing.T, svc *Service, ctx context.Context, owner string, knownRev int64, maxWait time.Duration) <-chan waitResult {
	t.Helper()
	done := make(chan waitResult, 1)
	go func() {
		rev, err := svc.WaitForRevisionForUser(ctx, owner, "Notes", knownRev, maxWait)
		done <- waitResult{rev, err}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for svc.waitingVaults() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("wait never started")
		}
		time.Sleep(time.Millisecond)
	}
	return done
}

func (s *Service) waitingVaults() int {
	s.waiters.mu.Lock()
	defer s.waiters.mu.Unlock()
	return len(s.waiters.vaults)
}

func receiveWait(t *testing.T, done <-chan waitResult) waitResult {
	t.Helper()
	select {
	case res := <-done:
		return res
	case <-time.After(5 * time.Second):
		t.Fatal("wait did not end")
		return waitResult{}
	}
}

func TestWaitForRevisionWakesOnCommit(t *testing.T) {
	svc := newWaitTestService(t)
	owner := metastore.DefaultOwnerID
	registerWaitTestVault(t, svc, owner)

	first := startWait(t, svc, context.Background(), owner, 0, time.Minute)
	second := startWait(t, svc, context.Background(), owner, 0, time.Minute)
	// The commit itself also proves that waiting holds neither a lock nor the only DB connection.
	commitWaitTestFile(t, svc, owner, 0)
	for _, done := range []<-chan waitResult{first, second} {
		if res := receiveWait(t, done); res.err != nil || res.rev != 1 {
			t.Fatalf("got rev=%d err=%v, want rev=1", res.rev, res.err)
		}
	}

	// A stale known revision is answered at once, in either direction.
	for _, known := range []int64{0, 7} {
		rev, err := svc.WaitForRevisionForUser(context.Background(), owner, "Notes", known, time.Minute)
		if err != nil || rev != 1 {
			t.Fatalf("known=%d: got rev=%d err=%v, want rev=1", known, rev, err)
		}
	}
	if n := svc.waitingVaults(); n != 0 {
		t.Fatalf("%d waiter entries leaked", n)
	}
}

func TestWaitForRevisionIsScopedToOwner(t *testing.T) {
	ctx := context.Background()
	svc := newWaitTestService(t)
	alice, err := svc.CreateUser(ctx, "alice@example.com", "Alice", "member", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	bob, err := svc.CreateUser(ctx, "bob@example.com", "Bob", "member", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	registerWaitTestVault(t, svc, alice.ID)
	registerWaitTestVault(t, svc, bob.ID)

	done := startWait(t, svc, ctx, alice.ID, 0, time.Second)
	commitWaitTestFile(t, svc, bob.ID, 0)
	if res := receiveWait(t, done); res.err != nil || res.rev != 0 {
		t.Fatalf("got rev=%d err=%v, want an unchanged rev=0 after the timeout", res.rev, res.err)
	}
}

func TestWaitForRevisionEndsEarly(t *testing.T) {
	owner := metastore.DefaultOwnerID
	cases := []struct {
		name string
		end  func(t *testing.T, svc *Service, cancel context.CancelFunc)
		want error
	}{
		{"disconnect", func(t *testing.T, svc *Service, _ context.CancelFunc) {
			if _, err := svc.DisconnectVaultForUser(context.Background(), owner, "Notes", 0); err != nil {
				t.Fatalf("DisconnectVaultForUser: %v", err)
			}
		}, metastore.ErrVaultDisconnected},
		{"client gone", func(_ *testing.T, _ *Service, cancel context.CancelFunc) { cancel() }, context.Canceled},
		{"shutdown", func(_ *testing.T, svc *Service, _ context.CancelFunc) { svc.StopWaiting() }, ErrShuttingDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := newWaitTestService(t)
			registerWaitTestVault(t, svc, owner)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := startWait(t, svc, ctx, owner, 0, time.Minute)
			tc.end(t, svc, cancel)
			if res := receiveWait(t, done); !errors.Is(res.err, tc.want) {
				t.Fatalf("got err=%v, want %v", res.err, tc.want)
			}
			if n := svc.waitingVaults(); n != 0 {
				t.Fatalf("%d waiter entries leaked", n)
			}
		})
	}
}
