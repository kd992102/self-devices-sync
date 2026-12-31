package syncsvc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"obsidian-sync-server/internal/blobstore"
	"obsidian-sync-server/internal/metastore"
)

var (
	ErrInvalidVault       = errors.New("invalid vault id")
	ErrInvalidPath        = errors.New("invalid file path")
	ErrInvalidChange      = errors.New("invalid change entry")
	ErrEmptyChanges       = errors.New("changes list must not be empty")
	ErrDuplicatePath      = errors.New("duplicate path in commit")
	ErrMissingBlob        = errors.New("referenced blob does not exist on server")
	ErrInvalidEncryption  = errors.New("unsupported encryption mode")
	ErrEncryptionRequired = errors.New("end-to-end encryption (aes-256-gcm) is required by server policy")
	ErrQuotaExceeded      = errors.New("user storage quota exceeded")
	ErrInvalidEmail       = errors.New("invalid email address")
	ErrShuttingDown       = errors.New("server is shutting down")
)

// ValidateVaultID allows human-friendly vault folder names (including Unicode & spaces)
// while strictly blocking path traversal, separators, leading dots, or control characters.
func ValidateVaultID(vaultID string) bool {
	if vaultID == "" || utf8.RuneCountInString(vaultID) > 100 {
		return false
	}
	if strings.TrimSpace(vaultID) != vaultID {
		return false
	}
	if strings.HasPrefix(vaultID, ".") || strings.Contains(vaultID, "..") {
		return false
	}
	for _, r := range vaultID {
		if r == '/' || r == '\\' || r == 0 || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func ValidateEmail(email string) bool {
	e := strings.TrimSpace(email)
	if len(e) < 5 || len(e) > 254 || strings.ContainsAny(e, " \t\r\n") {
		return false
	}
	at := strings.IndexByte(e, '@')
	if at <= 0 || at != strings.LastIndexByte(e, '@') || at == len(e)-1 {
		return false
	}
	domain := e[at+1:]
	return strings.Contains(domain, ".") && !strings.HasPrefix(domain, ".") && !strings.HasSuffix(domain, ".")
}

type CommitEvent struct {
	OwnerUserID string
	VaultID     string
	Rev         int64
	DeviceID    string
	Message     string
	CreatedAt   string
	Changes     []metastore.Change
}

// PostCommitHook receives successfully committed changes (e.g., Git Mirror).
type PostCommitHook interface {
	OnCommit(event CommitEvent)
	OnDeleteVault(ownerUserID, vaultID string)
}

const DefaultGCGracePeriod = 24 * time.Hour

type Service struct {
	blobs             *blobstore.Store
	meta              *metastore.Store
	hook              PostCommitHook
	requireE2EE       bool
	defaultQuotaBytes int64

	gcMu          sync.RWMutex
	gcGracePeriod time.Duration

	quotaMu       sync.Mutex
	userDiskBytes map[string]int64

	waiters *waiterHub
}

func New(blobs *blobstore.Store, meta *metastore.Store, hook PostCommitHook) *Service {
	return &Service{
		blobs:             blobs,
		meta:              meta,
		hook:              hook,
		defaultQuotaBytes: metastore.DefaultQuotaBytes,
		gcGracePeriod:     DefaultGCGracePeriod,
		userDiskBytes:     make(map[string]int64),
		waiters:           newWaiterHub(),
	}
}

func (s *Service) SetGCGracePeriod(d time.Duration) {
	s.gcMu.Lock()
	defer s.gcMu.Unlock()
	s.gcGracePeriod = d
}

func (s *Service) MaxBlobBytes() int64 {
	return s.blobs.MaxBytes()
}

func (s *Service) getOrLoadUserDiskBytesLocked(owner string) (int64, error) {
	if used, ok := s.userDiskBytes[owner]; ok {
		return used, nil
	}
	used, err := s.blobs.UserDiskBytes(owner)
	if err != nil {
		return 0, err
	}
	s.userDiskBytes[owner] = used
	return used, nil
}

func (s *Service) SetRequireE2EE(required bool) {
	s.requireE2EE = required
}

func (s *Service) RequireE2EE() bool {
	return s.requireE2EE
}

func (s *Service) SetDefaultQuotaBytes(quota int64) {
	if quota > 0 {
		s.defaultQuotaBytes = quota
	}
}

func (s *Service) DefaultQuotaBytes() int64 {
	return s.defaultQuotaBytes
}

func ValidatePath(p string) error {
	if p == "" || len(p) > 1024 {
		return ErrInvalidPath
	}
	if strings.ContainsRune(p, 0) || strings.Contains(p, `\`) {
		return ErrInvalidPath
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return ErrInvalidPath
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.EqualFold(seg, ".git") {
			return ErrInvalidPath
		}
	}
	return nil
}

func ValidateEncryption(enc string) bool {
	return enc == "" || enc == "none" || enc == "aes-256-gcm"
}

func normalizeOwner(ownerUserID string) string {
	if strings.TrimSpace(ownerUserID) == "" {
		return metastore.DefaultOwnerID
	}
	return strings.TrimSpace(ownerUserID)
}

// ---------------------------------------------------------------------------
// Users & Multi-Tenant Allowlist
// ---------------------------------------------------------------------------

func (s *Service) MigrateDefaultOwnerEmail(ctx context.Context, email string) error {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil
	}
	if !ValidateEmail(email) {
		return ErrInvalidEmail
	}
	return s.meta.MigrateDefaultOwnerEmail(ctx, email)
}

func (s *Service) EnsureSeededUsers(ctx context.Context, emails []string, role string) error {
	for _, raw := range emails {
		email := strings.ToLower(strings.TrimSpace(raw))
		if email == "" {
			continue
		}
		if !ValidateEmail(email) {
			return fmt.Errorf("%w: %q", ErrInvalidEmail, email)
		}
		uidHex, err := randomHex(8)
		if err != nil {
			return err
		}
		if _, err := s.meta.EnsureUserByEmail(ctx, "usr_"+uidHex, email, email, role, s.defaultQuotaBytes); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) GetUserByID(ctx context.Context, id string) (*metastore.User, error) {
	return s.meta.GetUserByID(ctx, id)
}

func (s *Service) GetUserByEmail(ctx context.Context, email string) (*metastore.User, error) {
	return s.meta.GetUserByEmail(ctx, email)
}

func (s *Service) ListUsers(ctx context.Context) ([]metastore.User, error) {
	return s.meta.ListUsers(ctx)
}

func (s *Service) CreateUser(ctx context.Context, email, displayName, role string, quotaBytes int64) (*metastore.User, error) {
	if !ValidateEmail(email) {
		return nil, ErrInvalidEmail
	}
	uidHex, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	if quotaBytes <= 0 {
		quotaBytes = s.defaultQuotaBytes
	}
	return s.meta.CreateUser(ctx, "usr_"+uidHex, email, displayName, role, quotaBytes)
}

func (s *Service) UpdateUser(ctx context.Context, id, role, status string, quotaBytes int64, displayName *string) (*metastore.User, error) {
	return s.meta.UpdateUser(ctx, id, role, status, quotaBytes, displayName)
}

func (s *Service) DeleteUser(ctx context.Context, id string) error {
	vaults, _ := s.meta.ListVaultsForUser(ctx, id, true)
	if err := s.meta.DeleteUser(ctx, id); err != nil {
		return err
	}
	for _, v := range vaults {
		s.waiters.notify(id, v.VaultID)
	}
	if s.hook != nil {
		for _, v := range vaults {
			s.hook.OnDeleteVault(id, v.VaultID)
		}
	}
	_ = s.blobs.DeleteOwnerDir(id)
	s.quotaMu.Lock()
	delete(s.userDiskBytes, id)
	s.quotaMu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// Vaults
// ---------------------------------------------------------------------------

func (s *Service) ListVaults(ctx context.Context, includeDisconnected bool) ([]metastore.VaultSummary, error) {
	return s.meta.ListVaultsForUser(ctx, metastore.DefaultOwnerID, includeDisconnected)
}

func (s *Service) ListVaultsForUser(ctx context.Context, ownerUserID string, includeDisconnected bool) ([]metastore.VaultSummary, error) {
	return s.meta.ListVaultsForUser(ctx, normalizeOwner(ownerUserID), includeDisconnected)
}

func (s *Service) ListAllVaults(ctx context.Context, includeDisconnected bool) ([]metastore.VaultSummary, error) {
	return s.meta.ListAllVaults(ctx, includeDisconnected)
}

func (s *Service) RegisterVault(ctx context.Context, vaultID string) (*metastore.VaultSummary, bool, error) {
	return s.RegisterVaultForUser(ctx, metastore.DefaultOwnerID, vaultID, metastore.RegisterVaultOptions{})
}

func (s *Service) RegisterVaultForUser(ctx context.Context, ownerUserID, vaultID string, opts metastore.RegisterVaultOptions) (*metastore.VaultSummary, bool, error) {
	if !ValidateVaultID(vaultID) {
		return nil, false, ErrInvalidVault
	}
	if !ValidateEncryption(opts.EncryptionMode) {
		return nil, false, ErrInvalidEncryption
	}
	if opts.EncryptionMode == "" {
		opts.EncryptionMode = "none"
	}
	if s.requireE2EE && opts.EncryptionMode != "aes-256-gcm" {
		return nil, false, ErrEncryptionRequired
	}
	if opts.EncryptionMode == "aes-256-gcm" {
		if strings.TrimSpace(opts.KDFSalt) == "" || strings.TrimSpace(opts.KeyCheck) == "" {
			return nil, false, fmt.Errorf("%w: kdf_salt and key_check are required for aes-256-gcm vaults", ErrInvalidEncryption)
		}
	}
	uid, err := randomHex(16)
	if err != nil {
		return nil, false, fmt.Errorf("generate vault uid: %w", err)
	}
	return s.meta.RegisterVaultForUser(ctx, normalizeOwner(ownerUserID), vaultID, uid, opts)
}

func (s *Service) DisconnectVault(ctx context.Context, vaultID string, retention time.Duration) (*metastore.VaultSummary, error) {
	return s.DisconnectVaultForUser(ctx, metastore.DefaultOwnerID, vaultID, retention)
}

func (s *Service) DisconnectVaultForUser(ctx context.Context, ownerUserID, vaultID string, retention time.Duration) (*metastore.VaultSummary, error) {
	if !ValidateVaultID(vaultID) {
		return nil, ErrInvalidVault
	}
	if retention <= 0 {
		retention = 30 * 24 * time.Hour
	}
	owner := normalizeOwner(ownerUserID)
	summary, err := s.meta.DisconnectVaultForUser(ctx, owner, vaultID, retention)
	if err != nil {
		return nil, err
	}
	s.waiters.notify(owner, vaultID)
	return summary, nil
}

func (s *Service) PurgeVault(ctx context.Context, vaultID string) error {
	return s.PurgeVaultForUser(ctx, metastore.DefaultOwnerID, vaultID)
}

func (s *Service) PurgeVaultForUser(ctx context.Context, ownerUserID, vaultID string) error {
	if !ValidateVaultID(vaultID) {
		return ErrInvalidVault
	}
	owner := normalizeOwner(ownerUserID)
	if err := s.meta.PurgeVaultForUser(ctx, owner, vaultID); err != nil {
		return err
	}
	s.waiters.notify(owner, vaultID)
	if s.hook != nil {
		s.hook.OnDeleteVault(owner, vaultID)
	}
	return nil
}

func (s *Service) PurgeExpiredDisconnectedVaults(ctx context.Context, now time.Time) (int, error) {
	expired, err := s.meta.FindExpiredDisconnectedVaults(ctx, now)
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, ref := range expired {
		if err := s.PurgeVaultForUser(ctx, ref.OwnerUserID, ref.VaultID); err != nil {
			if errors.Is(err, metastore.ErrNotFound) {
				continue
			}
			return purged, err
		}
		purged++
	}
	if purged > 0 {
		_, _ = s.GarbageCollectBlobs(ctx, false)
	}
	return purged, nil
}

// ---------------------------------------------------------------------------
// Sync Operations (Strictly Scoped by ownerUserID)
// ---------------------------------------------------------------------------

func (s *Service) GetManifest(ctx context.Context, vaultID string) (*metastore.Manifest, error) {
	return s.GetManifestForUser(ctx, metastore.DefaultOwnerID, vaultID)
}

func (s *Service) GetManifestForUser(ctx context.Context, ownerUserID, vaultID string) (*metastore.Manifest, error) {
	return s.GetManifestIfChangedForUser(ctx, ownerUserID, vaultID, 0)
}

// GetManifestIfChangedForUser omits the file list when the vault is still at knownRev (0 = always include it).
func (s *Service) GetManifestIfChangedForUser(ctx context.Context, ownerUserID, vaultID string, knownRev int64) (*metastore.Manifest, error) {
	if !ValidateVaultID(vaultID) {
		return nil, ErrInvalidVault
	}
	return s.meta.GetManifestIfChangedForUser(ctx, normalizeOwner(ownerUserID), vaultID, knownRev)
}

// WaitForRevisionForUser returns the vault's revision as soon as it differs from knownRev, or the
// unchanged revision once maxWait has passed. It holds no lock and no database connection while
// waiting, so any number of idle devices can wait without slowing down syncs.
func (s *Service) WaitForRevisionForUser(ctx context.Context, ownerUserID, vaultID string, knownRev int64, maxWait time.Duration) (int64, error) {
	if !ValidateVaultID(vaultID) {
		return 0, ErrInvalidVault
	}
	owner := normalizeOwner(ownerUserID)
	timer := time.NewTimer(maxWait)
	defer timer.Stop()

	for {
		// Subscribe before reading the revision, so a commit in between cannot be missed.
		changed, release := s.waiters.subscribe(owner, vaultID)
		rev, err := s.meta.GetVaultRevForUser(ctx, owner, vaultID)
		if err != nil || rev != knownRev {
			release()
			return rev, err
		}
		select {
		case <-changed:
			release()
		case <-timer.C:
			release()
			return rev, nil
		case <-ctx.Done():
			release()
			return 0, ctx.Err()
		case <-s.waiters.stopped:
			release()
			return 0, ErrShuttingDown
		}
	}
}

// StopWaiting ends all current and future waits, so long polls cannot hold up a server shutdown.
func (s *Service) StopWaiting() {
	s.waiters.stop()
}

func (s *Service) GetRevisionCreatedAtForUser(ctx context.Context, ownerUserID, vaultID string, rev int64) (string, error) {
	if !ValidateVaultID(vaultID) {
		return "", ErrInvalidVault
	}
	return s.meta.GetRevisionCreatedAtForUser(ctx, normalizeOwner(ownerUserID), vaultID, rev)
}

func (s *Service) FindMissingBlobs(hashes []string) ([]string, error) {
	return s.FindMissingBlobsForUser(metastore.DefaultOwnerID, hashes)
}

func (s *Service) FindMissingBlobsForUser(ownerUserID string, hashes []string) ([]string, error) {
	owner := normalizeOwner(ownerUserID)
	s.gcMu.RLock()
	defer s.gcMu.RUnlock()

	seen := make(map[string]struct{}, len(hashes))
	missing := make([]string, 0)
	for _, h := range hashes {
		if !blobstore.ValidateHash(h) {
			return nil, fmt.Errorf("%w: %q", blobstore.ErrInvalidHash, h)
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		if !s.blobs.HasForUser(owner, h) {
			missing = append(missing, h)
		} else {
			// Refresh mtime so an older unreferenced blob that is about to be committed
			// cannot be deleted by concurrent or imminent GC.
			_ = s.blobs.TouchForUser(owner, h)
		}
	}
	return missing, nil
}

func (s *Service) PutBlob(hash string, r io.Reader) (int64, bool, error) {
	return s.PutBlobForUser(context.Background(), metastore.DefaultOwnerID, hash, r)
}

func (s *Service) PutBlobForUser(ctx context.Context, ownerUserID, hash string, r io.Reader) (int64, bool, error) {
	owner := normalizeOwner(ownerUserID)

	// Check user quota using the per-user cached counter (avoids O(N^2) directory scans).
	var quota int64
	if u, err := s.meta.GetUserByID(ctx, owner); err == nil && u.QuotaBytes > 0 {
		quota = u.QuotaBytes
	}

	alreadyExists := s.blobs.HasForUser(owner, hash)
	if !alreadyExists && quota > 0 {
		s.quotaMu.Lock()
		used, err := s.getOrLoadUserDiskBytesLocked(owner)
		s.quotaMu.Unlock()
		if err == nil && used >= quota {
			return 0, false, ErrQuotaExceeded
		}
	}

	// Receive the body before taking gcMu: a waiting GC blocks every new reader of the lock, so
	// one slow or stalled upload must never hold it while streaming.
	staged, err := s.blobs.StageForUser(owner, hash, r)
	if err != nil {
		return 0, false, err
	}
	defer staged.Discard()

	s.gcMu.RLock()
	defer s.gcMu.RUnlock()

	// A GC that ran while the body was streaming may have dropped this owner from the usage cache.
	// Reload it before publishing: loading afterwards would already include the new blob on disk and
	// count it twice. No GC can run again until the lock is released.
	if quota > 0 {
		s.quotaMu.Lock()
		_, _ = s.getOrLoadUserDiskBytesLocked(owner)
		s.quotaMu.Unlock()
	}

	diskBytes, existed, err := staged.Commit()
	if err != nil {
		return 0, false, err
	}
	if !existed {
		s.quotaMu.Lock()
		if quota > 0 {
			used, uErr := s.getOrLoadUserDiskBytesLocked(owner)
			if uErr == nil && used+diskBytes > quota {
				_ = s.blobs.DeleteForUser(owner, hash)
				s.quotaMu.Unlock()
				return 0, false, ErrQuotaExceeded
			}
			if uErr == nil {
				s.userDiskBytes[owner] = used + diskBytes
			}
		} else if used, ok := s.userDiskBytes[owner]; ok {
			s.userDiskBytes[owner] = used + diskBytes
		}
		s.quotaMu.Unlock()
	}
	return staged.RawSize(), existed, nil
}

func (s *Service) OpenBlob(hash string) (io.ReadCloser, error) {
	return s.OpenBlobForUser(metastore.DefaultOwnerID, hash)
}

func (s *Service) OpenBlobForUser(ownerUserID, hash string) (io.ReadCloser, error) {
	return s.blobs.OpenForUser(normalizeOwner(ownerUserID), hash)
}

func (s *Service) Commit(ctx context.Context, in metastore.CommitInput) (*metastore.CommitResult, error) {
	in.OwnerUserID = normalizeOwner(in.OwnerUserID)
	if !ValidateVaultID(in.VaultID) {
		return nil, ErrInvalidVault
	}
	if len(in.Changes) == 0 {
		return nil, ErrEmptyChanges
	}

	seenPaths := make(map[string]struct{}, len(in.Changes))
	normalized := make([]metastore.Change, len(in.Changes))

	s.gcMu.RLock()
	for i, ch := range in.Changes {
		if err := ValidatePath(ch.Path); err != nil {
			s.gcMu.RUnlock()
			return nil, fmt.Errorf("%w: %q", err, ch.Path)
		}
		if _, dup := seenPaths[ch.Path]; dup {
			s.gcMu.RUnlock()
			return nil, fmt.Errorf("%w: %q", ErrDuplicatePath, ch.Path)
		}
		seenPaths[ch.Path] = struct{}{}

		if !ValidateEncryption(ch.Encryption) {
			s.gcMu.RUnlock()
			return nil, fmt.Errorf("%w: %q", ErrInvalidEncryption, ch.Encryption)
		}
		if ch.Encryption == "" {
			ch.Encryption = "none"
		}

		switch ch.Op {
		case "upsert":
			if s.requireE2EE && ch.Encryption != "aes-256-gcm" {
				s.gcMu.RUnlock()
				return nil, ErrEncryptionRequired
			}
			if !blobstore.ValidateHash(ch.Hash) {
				s.gcMu.RUnlock()
				return nil, fmt.Errorf("%w: invalid hash for %q", ErrInvalidChange, ch.Path)
			}
			if !s.blobs.HasForUser(in.OwnerUserID, ch.Hash) {
				s.gcMu.RUnlock()
				return nil, fmt.Errorf("%w: %s (%s)", ErrMissingBlob, ch.Hash, ch.Path)
			}
		case "delete":
			ch.Hash = ""
			ch.Size = 0
		default:
			s.gcMu.RUnlock()
			return nil, fmt.Errorf("%w: unsupported op %q", ErrInvalidChange, ch.Op)
		}

		normalized[i] = ch
	}

	in.Changes = normalized
	res, err := s.meta.Commit(ctx, in)
	s.gcMu.RUnlock()
	if err != nil {
		return nil, err
	}
	s.waiters.notify(in.OwnerUserID, in.VaultID)

	if s.hook != nil {
		changesCopy := make([]metastore.Change, len(normalized))
		copy(changesCopy, normalized)
		s.hook.OnCommit(CommitEvent{
			OwnerUserID: in.OwnerUserID,
			VaultID:     in.VaultID,
			Rev:         res.Rev,
			DeviceID:    in.DeviceID,
			Message:     in.Message,
			CreatedAt:   res.CreatedAt,
			Changes:     changesCopy,
		})
	}

	return res, nil
}

func (s *Service) ListRevisions(ctx context.Context, vaultID string, limit, offset int) (*metastore.RevisionList, error) {
	return s.ListRevisionsForUser(ctx, metastore.DefaultOwnerID, vaultID, limit, offset)
}

func (s *Service) ListRevisionsForUser(ctx context.Context, ownerUserID, vaultID string, limit, offset int) (*metastore.RevisionList, error) {
	if !ValidateVaultID(vaultID) {
		return nil, ErrInvalidVault
	}
	return s.meta.ListRevisionsForUser(ctx, normalizeOwner(ownerUserID), vaultID, limit, offset)
}

func (s *Service) GetRevisionSnapshot(ctx context.Context, vaultID string, rev int64) (*metastore.RevisionSnapshot, error) {
	return s.GetRevisionSnapshotForUser(ctx, metastore.DefaultOwnerID, vaultID, rev)
}

func (s *Service) GetRevisionSnapshotForUser(ctx context.Context, ownerUserID, vaultID string, rev int64) (*metastore.RevisionSnapshot, error) {
	if !ValidateVaultID(vaultID) {
		return nil, ErrInvalidVault
	}
	if rev <= 0 {
		return nil, metastore.ErrNotFound
	}
	return s.meta.GetRevisionSnapshotForUser(ctx, normalizeOwner(ownerUserID), vaultID, rev)
}

func (s *Service) GetFileHistory(ctx context.Context, vaultID, path string, limit int) ([]metastore.FileHistoryEntry, error) {
	return s.GetFileHistoryForUser(ctx, metastore.DefaultOwnerID, vaultID, path, limit)
}

func (s *Service) GetFileHistoryForUser(ctx context.Context, ownerUserID, vaultID, path string, limit int) ([]metastore.FileHistoryEntry, error) {
	if !ValidateVaultID(vaultID) {
		return nil, ErrInvalidVault
	}
	if err := ValidatePath(path); err != nil {
		return nil, err
	}
	return s.meta.GetFileHistoryForUser(ctx, normalizeOwner(ownerUserID), vaultID, path, limit)
}

type GCReport struct {
	DryRun        bool  `json:"dry_run"`
	Scanned       int   `json:"scanned"`
	Referenced    int   `json:"referenced"`
	Deleted       int   `json:"deleted"`
	SkippedRecent int   `json:"skipped_recent"`
	FreedBytes    int64 `json:"freed_bytes"`
}

// GarbageCollectBlobs removes on-disk blobs that are no longer referenced by any revision across any owner,
// respecting the configured grace period to avoid deleting blobs from in-flight uploads.
func (s *Service) GarbageCollectBlobs(ctx context.Context, dryRun bool) (*GCReport, error) {
	return s.GarbageCollectBlobsWithOptions(ctx, dryRun, false)
}

// GarbageCollectBlobsWithOptions runs blob GC under an exclusive lock against commits/uploads.
// When force is true, the mtime grace period is bypassed (safe for immediate manual reclaim when no uploads are in flight).
func (s *Service) GarbageCollectBlobsWithOptions(ctx context.Context, dryRun bool, force bool) (*GCReport, error) {
	s.gcMu.Lock()
	defer s.gcMu.Unlock()

	referenced, err := s.meta.AllReferencedBlobs(ctx)
	if err != nil {
		return nil, fmt.Errorf("query referenced blobs: %w", err)
	}
	allBlobs, err := s.blobs.ListAll()
	if err != nil {
		return nil, fmt.Errorf("list blobs: %w", err)
	}

	applyGrace := !force && s.gcGracePeriod > 0
	cutoff := time.Now().Add(-s.gcGracePeriod)
	reconciledUsage := make(map[string]int64)

	report := &GCReport{
		DryRun:     dryRun,
		Scanned:    len(allBlobs),
		Referenced: len(referenced),
	}
	for _, b := range allBlobs {
		key := metastore.OwnerBlobKey{OwnerUserID: b.OwnerID, Hash: b.Hash}
		if _, ok := referenced[key]; ok {
			reconciledUsage[b.OwnerID] += b.DiskBytes
			continue
		}
		if applyGrace && !b.ModTime.IsZero() && b.ModTime.After(cutoff) {
			report.SkippedRecent++
			reconciledUsage[b.OwnerID] += b.DiskBytes
			continue
		}
		if !dryRun {
			if err := s.blobs.DeleteForUser(b.OwnerID, b.Hash); err != nil {
				return report, fmt.Errorf("delete orphan blob %s/%s: %w", b.OwnerID, b.Hash, err)
			}
		}
		report.Deleted++
		report.FreedBytes += b.DiskBytes
	}

	if !dryRun {
		s.quotaMu.Lock()
		s.userDiskBytes = reconciledUsage
		s.quotaMu.Unlock()
	}
	return report, nil
}

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *Service) RegisterDevice(ctx context.Context, name, platform string) (*metastore.Device, string, error) {
	return s.RegisterDeviceForUser(ctx, metastore.DefaultOwnerID, name, platform)
}

func (s *Service) RegisterDeviceForUser(ctx context.Context, ownerUserID, name, platform string) (*metastore.Device, string, error) {
	owner := normalizeOwner(ownerUserID)
	idSuffix, err := randomHex(6)
	if err != nil {
		return nil, "", fmt.Errorf("generate device id: %w", err)
	}
	tokHex, err := randomHex(32)
	if err != nil {
		return nil, "", fmt.Errorf("generate device token: %w", err)
	}

	platform = strings.ToLower(strings.TrimSpace(platform))
	if len(platform) > 24 {
		platform = platform[:24]
	}
	if platform == "" {
		platform = "device"
	}

	name = strings.TrimSpace(name)
	if len(name) > 64 {
		name = name[:64]
	}
	deviceID := fmt.Sprintf("%s-%s", platform, idSuffix[:6])
	if name == "" {
		name = deviceID
	}

	rawToken := "sds_dev_" + tokHex
	dev, err := s.meta.CreateDeviceForUser(ctx, owner, deviceID, name, platform, HashToken(rawToken))
	if err != nil {
		return nil, "", err
	}
	return dev, rawToken, nil
}

func (s *Service) AuthenticateDeviceToken(ctx context.Context, rawToken string) (*metastore.Device, error) {
	if !strings.HasPrefix(rawToken, "sds_dev_") {
		return nil, metastore.ErrNotFound
	}
	return s.meta.AuthenticateDevice(ctx, HashToken(rawToken))
}

func (s *Service) ListDevices(ctx context.Context) ([]metastore.Device, error) {
	return s.meta.ListAllDevices(ctx)
}

func (s *Service) ListDevicesForUser(ctx context.Context, ownerUserID string) ([]metastore.Device, error) {
	return s.meta.ListDevicesForUser(ctx, normalizeOwner(ownerUserID))
}

func (s *Service) RevokeDevice(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return metastore.ErrNotFound
	}
	return s.meta.RevokeDevice(ctx, id)
}

func (s *Service) RevokeDeviceForUser(ctx context.Context, ownerUserID, id string) error {
	if strings.TrimSpace(id) == "" {
		return metastore.ErrNotFound
	}
	return s.meta.RevokeDeviceForUser(ctx, normalizeOwner(ownerUserID), id)
}

func (s *Service) PurgeExpiredRevokedDevices(ctx context.Context, now time.Time, retention time.Duration) (int64, error) {
	if retention <= 0 {
		retention = 3 * 24 * time.Hour
	}
	return s.meta.PurgeExpiredRevokedDevices(ctx, now.UTC().Add(-retention))
}
