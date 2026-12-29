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
	"time"
	"unicode"
	"unicode/utf8"

	"obsidian-sync-server/internal/blobstore"
	"obsidian-sync-server/internal/metastore"
)

var (
	ErrInvalidVault      = errors.New("invalid vault id")
	ErrInvalidPath       = errors.New("invalid file path")
	ErrInvalidChange     = errors.New("invalid change entry")
	ErrEmptyChanges      = errors.New("changes list must not be empty")
	ErrDuplicatePath     = errors.New("duplicate path in commit")
	ErrMissingBlob       = errors.New("referenced blob does not exist on server")
	ErrInvalidEncryption = errors.New("unsupported encryption mode")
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

func (s *Service) ListVaults(ctx context.Context, includeDisconnected bool) ([]metastore.VaultSummary, error) {
	return s.meta.ListVaults(ctx, includeDisconnected)
}

func (s *Service) RegisterVault(ctx context.Context, vaultID string) (*metastore.VaultSummary, bool, error) {
	if !ValidateVaultID(vaultID) {
		return nil, false, ErrInvalidVault
	}
	uid, err := randomHex(16)
	if err != nil {
		return nil, false, fmt.Errorf("generate vault uid: %w", err)
	}
	return s.meta.RegisterVault(ctx, vaultID, uid)
}

// DisconnectVault stops sync for a vault across all devices while retaining its server-side
// Git mirror archive for the configured retention period (default 30 days).
func (s *Service) DisconnectVault(ctx context.Context, vaultID string, retention time.Duration) (*metastore.VaultSummary, error) {
	if !ValidateVaultID(vaultID) {
		return nil, ErrInvalidVault
	}
	if retention <= 0 {
		retention = 30 * 24 * time.Hour
	}
	return s.meta.DisconnectVault(ctx, vaultID, retention)
}

// PurgeVault permanently deletes a vault's DB record AND its server-side Git mirror archive.
func (s *Service) PurgeVault(ctx context.Context, vaultID string) error {
	if !ValidateVaultID(vaultID) {
		return ErrInvalidVault
	}
	if err := s.meta.PurgeVault(ctx, vaultID); err != nil {
		return err
	}
	if s.hook != nil {
		s.hook.OnDeleteVault(vaultID)
	}
	return nil
}

// PurgeExpiredDisconnectedVaults deletes Git archives & DB tombstones for disconnected vaults
// past their retention deadline, then runs orphan blob GC if any were purged.
func (s *Service) PurgeExpiredDisconnectedVaults(ctx context.Context, now time.Time) (int, error) {
	expired, err := s.meta.FindExpiredDisconnectedVaults(ctx, now)
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, vaultID := range expired {
		if err := s.PurgeVault(ctx, vaultID); err != nil {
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

type CommitEvent struct {
	VaultID   string
	Rev       int64
	DeviceID  string
	Message   string
	CreatedAt string
	Changes   []metastore.Change
}

// PostCommitHook receives successfully committed changes (e.g., Git Mirror).
type PostCommitHook interface {
	OnCommit(event CommitEvent)
	OnDeleteVault(vaultID string)
}

type Service struct {
	blobs *blobstore.Store
	meta  *metastore.Store
	hook  PostCommitHook
}

func New(blobs *blobstore.Store, meta *metastore.Store, hook PostCommitHook) *Service {
	return &Service{
		blobs: blobs,
		meta:  meta,
		hook:  hook,
	}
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
		if seg == "" || seg == "." || seg == ".." {
			return ErrInvalidPath
		}
	}
	return nil
}

func ValidateEncryption(enc string) bool {
	return enc == "" || enc == "none" || enc == "aes-256-gcm"
}

func (s *Service) GetManifest(ctx context.Context, vaultID string) (*metastore.Manifest, error) {
	if !ValidateVaultID(vaultID) {
		return nil, ErrInvalidVault
	}
	return s.meta.GetManifest(ctx, vaultID)
}

func (s *Service) FindMissingBlobs(hashes []string) ([]string, error) {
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
		if !s.blobs.Has(h) {
			missing = append(missing, h)
		}
	}
	return missing, nil
}

func (s *Service) PutBlob(hash string, r io.Reader) (int64, bool, error) {
	return s.blobs.Put(hash, r)
}

func (s *Service) OpenBlob(hash string) (io.ReadCloser, error) {
	return s.blobs.Open(hash)
}

func (s *Service) Commit(ctx context.Context, in metastore.CommitInput) (*metastore.CommitResult, error) {
	if !ValidateVaultID(in.VaultID) {
		return nil, ErrInvalidVault
	}
	if len(in.Changes) == 0 {
		return nil, ErrEmptyChanges
	}

	seenPaths := make(map[string]struct{}, len(in.Changes))
	normalized := make([]metastore.Change, len(in.Changes))

	for i, ch := range in.Changes {
		if err := ValidatePath(ch.Path); err != nil {
			return nil, fmt.Errorf("%w: %q", err, ch.Path)
		}
		if _, dup := seenPaths[ch.Path]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicatePath, ch.Path)
		}
		seenPaths[ch.Path] = struct{}{}

		if !ValidateEncryption(ch.Encryption) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidEncryption, ch.Encryption)
		}
		if ch.Encryption == "" {
			ch.Encryption = "none"
		}

		switch ch.Op {
		case "upsert":
			if !blobstore.ValidateHash(ch.Hash) {
				return nil, fmt.Errorf("%w: invalid hash for %q", ErrInvalidChange, ch.Path)
			}
			if !s.blobs.Has(ch.Hash) {
				return nil, fmt.Errorf("%w: %s (%s)", ErrMissingBlob, ch.Hash, ch.Path)
			}
		case "delete":
			ch.Hash = ""
			ch.Size = 0
		default:
			return nil, fmt.Errorf("%w: unsupported op %q", ErrInvalidChange, ch.Op)
		}

		normalized[i] = ch
	}

	in.Changes = normalized
	res, err := s.meta.Commit(ctx, in)
	if err != nil {
		return nil, err
	}

	if s.hook != nil {
		changesCopy := make([]metastore.Change, len(normalized))
		copy(changesCopy, normalized)
		s.hook.OnCommit(CommitEvent{
			VaultID:   in.VaultID,
			Rev:       res.Rev,
			DeviceID:  in.DeviceID,
			Message:   in.Message,
			CreatedAt: res.CreatedAt,
			Changes:   changesCopy,
		})
	}

	return res, nil
}

func (s *Service) ListRevisions(ctx context.Context, vaultID string, limit, offset int) (*metastore.RevisionList, error) {
	if !ValidateVaultID(vaultID) {
		return nil, ErrInvalidVault
	}
	return s.meta.ListRevisions(ctx, vaultID, limit, offset)
}

func (s *Service) GetRevisionSnapshot(ctx context.Context, vaultID string, rev int64) (*metastore.RevisionSnapshot, error) {
	if !ValidateVaultID(vaultID) {
		return nil, ErrInvalidVault
	}
	if rev <= 0 {
		return nil, metastore.ErrNotFound
	}
	return s.meta.GetRevisionSnapshot(ctx, vaultID, rev)
}

func (s *Service) GetFileHistory(ctx context.Context, vaultID, path string, limit int) ([]metastore.FileHistoryEntry, error) {
	if !ValidateVaultID(vaultID) {
		return nil, ErrInvalidVault
	}
	if err := ValidatePath(path); err != nil {
		return nil, err
	}
	return s.meta.GetFileHistory(ctx, vaultID, path, limit)
}

type GCReport struct {
	DryRun     bool  `json:"dry_run"`
	Scanned    int   `json:"scanned"`
	Referenced int   `json:"referenced"`
	Deleted    int   `json:"deleted"`
	FreedBytes int64 `json:"freed_bytes"`
}

// GarbageCollectBlobs removes on-disk blobs that are no longer referenced by any revision across any vault.
func (s *Service) GarbageCollectBlobs(ctx context.Context, dryRun bool) (*GCReport, error) {
	referenced, err := s.meta.AllReferencedHashes(ctx)
	if err != nil {
		return nil, fmt.Errorf("query referenced hashes: %w", err)
	}
	allBlobs, err := s.blobs.ListAll()
	if err != nil {
		return nil, fmt.Errorf("list blobs: %w", err)
	}

	report := &GCReport{
		DryRun:     dryRun,
		Scanned:    len(allBlobs),
		Referenced: len(referenced),
	}
	for _, b := range allBlobs {
		if _, ok := referenced[b.Hash]; ok {
			continue
		}
		if !dryRun {
			if err := s.blobs.Delete(b.Hash); err != nil {
				return report, fmt.Errorf("delete orphan blob %s: %w", b.Hash, err)
			}
		}
		report.Deleted++
		report.FreedBytes += b.DiskBytes
	}
	return report, nil
}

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
	dev, err := s.meta.CreateDevice(ctx, deviceID, name, platform, HashToken(rawToken))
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
	return s.meta.ListDevices(ctx)
}

func (s *Service) RevokeDevice(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return metastore.ErrNotFound
	}
	return s.meta.RevokeDevice(ctx, id)
}

// PurgeExpiredRevokedDevices deletes revoked device records older than retention (default 3 days).
func (s *Service) PurgeExpiredRevokedDevices(ctx context.Context, now time.Time, retention time.Duration) (int64, error) {
	if retention <= 0 {
		retention = 3 * 24 * time.Hour
	}
	return s.meta.PurgeExpiredRevokedDevices(ctx, now.UTC().Add(-retention))
}
