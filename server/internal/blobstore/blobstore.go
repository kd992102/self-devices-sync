package blobstore

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const DefaultOwnerID = "default"

var (
	ErrInvalidHash  = errors.New("invalid sha256 hash")
	ErrInvalidOwner = errors.New("invalid blob owner id")
	ErrHashMismatch = errors.New("content hash does not match expected hash")
	ErrTooLarge     = errors.New("blob exceeds maximum allowed size")
	ErrNotFound     = errors.New("blob not found")
)

var (
	hashPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ownerPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
)

// Store persists content-addressed gzip-compressed blobs on disk, isolated per owner.
// The legacy "default" owner uses <root>/<aa>/<bb>/<hash>.gz for full backward compatibility,
// while additional users use <root>/users/<owner>/<aa>/<bb>/<hash>.gz.
type Store struct {
	root     string
	tmpDir   string
	maxBytes int64
	renameMu sync.Mutex
}

func (s *Store) MaxBytes() int64 {
	return s.maxBytes
}

func New(root string, maxBytes int64) (*Store, error) {
	if maxBytes <= 0 {
		maxBytes = 50 * 1024 * 1024 // 50 MiB default
	}
	tmpDir := filepath.Join(root, ".tmp")
	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		return nil, fmt.Errorf("create blob tmp dir: %w", err)
	}
	return &Store{
		root:     root,
		tmpDir:   tmpDir,
		maxBytes: maxBytes,
	}, nil
}

func ValidateHash(hash string) bool {
	return hashPattern.MatchString(hash)
}

func NormalizeOwner(ownerID string) (string, error) {
	if ownerID == "" || ownerID == DefaultOwnerID {
		return DefaultOwnerID, nil
	}
	if !ownerPattern.MatchString(ownerID) || ownerID == "users" {
		return "", fmt.Errorf("%w: %q", ErrInvalidOwner, ownerID)
	}
	return ownerID, nil
}

func (s *Store) ownerRoot(ownerID string) string {
	if ownerID == "" || ownerID == DefaultOwnerID {
		return s.root
	}
	return filepath.Join(s.root, "users", ownerID)
}

func (s *Store) blobPath(ownerID, hash string) string {
	return filepath.Join(s.ownerRoot(ownerID), hash[0:2], hash[2:4], hash+".gz")
}

func (s *Store) Has(hash string) bool {
	return s.HasForUser(DefaultOwnerID, hash)
}

func (s *Store) HasForUser(ownerID, hash string) bool {
	owner, err := NormalizeOwner(ownerID)
	if err != nil || !ValidateHash(hash) {
		return false
	}
	info, statErr := os.Stat(s.blobPath(owner, hash))
	return statErr == nil && !info.IsDir()
}

// TouchForUser updates a blob's modification timestamp so active uploads or
// blobs/missing checks reset the GC grace-period clock.
func (s *Store) TouchForUser(ownerID, hash string) error {
	owner, err := NormalizeOwner(ownerID)
	if err != nil {
		return err
	}
	if !ValidateHash(hash) {
		return ErrInvalidHash
	}
	now := time.Now()
	if err := os.Chtimes(s.blobPath(owner, hash), now, now); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Put streams r into the default owner's CAS store.
func (s *Store) Put(expectedHash string, r io.Reader) (size int64, existed bool, err error) {
	rawSize, _, existed, err := s.PutForUser(DefaultOwnerID, expectedHash, r)
	return rawSize, existed, err
}

// PutForUser streams r, verifies its SHA-256 matches expectedHash, gzip-compresses it,
// and atomically places it into the owner's isolated content-addressed store.
func (s *Store) PutForUser(ownerID, expectedHash string, r io.Reader) (rawSize int64, diskBytes int64, existed bool, err error) {
	staged, err := s.StageForUser(ownerID, expectedHash, r)
	if err != nil {
		return 0, 0, false, err
	}
	defer staged.Discard()
	diskBytes, existed, err = staged.Commit()
	if err != nil {
		return 0, 0, false, err
	}
	return staged.RawSize(), diskBytes, existed, nil
}

// StagedBlob is a fully received and verified upload that is not yet visible in the store.
type StagedBlob struct {
	store   *Store
	tmpPath string
	dst     string
	rawSize int64
	gzSize  int64
}

func (b *StagedBlob) RawSize() int64 {
	return b.rawSize
}

// Discard removes the temp file. It is a no-op after the blob was moved into the store.
func (b *StagedBlob) Discard() {
	if b.tmpPath != "" {
		_ = os.Remove(b.tmpPath)
		b.tmpPath = ""
	}
}

// Commit atomically publishes the staged blob, or refreshes the existing copy's mtime.
func (b *StagedBlob) Commit() (diskBytes int64, existed bool, err error) {
	b.store.renameMu.Lock()
	defer b.store.renameMu.Unlock()

	if existingInfo, err := os.Stat(b.dst); err == nil {
		now := time.Now()
		_ = os.Chtimes(b.dst, now, now)
		return existingInfo.Size(), true, nil
	}
	if err := os.MkdirAll(filepath.Dir(b.dst), 0o750); err != nil {
		return 0, false, fmt.Errorf("create shard dir: %w", err)
	}
	if err := os.Rename(b.tmpPath, b.dst); err != nil {
		return 0, false, fmt.Errorf("commit blob file: %w", err)
	}
	b.tmpPath = ""
	return b.gzSize, false, nil
}

// StageForUser receives and verifies an upload into a temp file without publishing it, so callers
// can do the slow network part without holding any lock. Callers must always call Discard.
func (s *Store) StageForUser(ownerID, expectedHash string, r io.Reader) (*StagedBlob, error) {
	owner, err := NormalizeOwner(ownerID)
	if err != nil {
		return nil, err
	}
	if !ValidateHash(expectedHash) {
		return nil, ErrInvalidHash
	}

	tmpFile, err := os.CreateTemp(s.tmpDir, "upload-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	gzw := gzip.NewWriter(tmpFile)
	limited := io.LimitReader(r, s.maxBytes+1)

	n, err := io.Copy(io.MultiWriter(hasher, gzw), limited)
	if err != nil {
		_ = gzw.Close()
		return nil, fmt.Errorf("stream blob: %w", err)
	}
	if n > s.maxBytes {
		_ = gzw.Close()
		return nil, ErrTooLarge
	}
	if err := gzw.Close(); err != nil {
		return nil, fmt.Errorf("finalize gzip: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		return nil, fmt.Errorf("sync temp file: %w", err)
	}
	tmpInfo, statErr := tmpFile.Stat()
	var gzSize int64
	if statErr == nil {
		gzSize = tmpInfo.Size()
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close temp file: %w", err)
	}

	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if actualHash != expectedHash {
		return nil, ErrHashMismatch
	}

	cleanup = false
	return &StagedBlob{
		store:   s,
		tmpPath: tmpPath,
		dst:     s.blobPath(owner, expectedHash),
		rawSize: n,
		gzSize:  gzSize,
	}, nil
}

type gzipReadCloser struct {
	gz *gzip.Reader
	f  *os.File
}

func (g *gzipReadCloser) Read(p []byte) (int, error) {
	return g.gz.Read(p)
}

func (g *gzipReadCloser) Close() error {
	err1 := g.gz.Close()
	err2 := g.f.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

// Open returns a reader over the decompressed raw bytes of a blob in the default owner's store.
func (s *Store) Open(hash string) (io.ReadCloser, error) {
	return s.OpenForUser(DefaultOwnerID, hash)
}

// OpenForUser returns a reader over the decompressed raw bytes of a blob in ownerID's store.
func (s *Store) OpenForUser(ownerID, hash string) (io.ReadCloser, error) {
	owner, err := NormalizeOwner(ownerID)
	if err != nil {
		return nil, err
	}
	if !ValidateHash(hash) {
		return nil, ErrInvalidHash
	}
	f, err := os.Open(s.blobPath(owner, hash))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("open blob: %w", err)
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("open gzip reader: %w", err)
	}
	return &gzipReadCloser{gz: gz, f: f}, nil
}

func (s *Store) ReadAll(hash string) ([]byte, error) {
	return s.ReadAllForUser(DefaultOwnerID, hash)
}

func (s *Store) ReadAllForUser(ownerID, hash string) ([]byte, error) {
	rc, err := s.OpenForUser(ownerID, hash)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func (s *Store) Delete(hash string) error {
	return s.DeleteForUser(DefaultOwnerID, hash)
}

func (s *Store) DeleteForUser(ownerID, hash string) error {
	owner, err := NormalizeOwner(ownerID)
	if err != nil {
		return err
	}
	if !ValidateHash(hash) {
		return ErrInvalidHash
	}
	err = os.Remove(s.blobPath(owner, hash))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// DeleteOwnerDir removes all stored blobs for a non-default user.
func (s *Store) DeleteOwnerDir(ownerID string) error {
	owner, err := NormalizeOwner(ownerID)
	if err != nil {
		return err
	}
	if owner == DefaultOwnerID {
		return nil
	}
	return os.RemoveAll(s.ownerRoot(owner))
}

type BlobInfo struct {
	OwnerID   string
	Hash      string
	DiskBytes int64
	ModTime   time.Time
}

// ListForUser enumerates all persisted blobs owned by ownerID.
func (s *Store) ListForUser(ownerID string) ([]BlobInfo, error) {
	owner, err := NormalizeOwner(ownerID)
	if err != nil {
		return nil, err
	}
	base := s.ownerRoot(owner)
	if _, statErr := os.Stat(base); errors.Is(statErr, os.ErrNotExist) {
		return []BlobInfo{}, nil
	}

	out := []BlobInfo{}
	err = filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".tmp" {
				return filepath.SkipDir
			}
			// When listing default owner (at root), skip the multi-user "users" subtree.
			if owner == DefaultOwnerID && path == filepath.Join(s.root, "users") {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".gz") {
			return nil
		}
		hash := strings.TrimSuffix(name, ".gz")
		if !ValidateHash(hash) {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		out = append(out, BlobInfo{
			OwnerID:   owner,
			Hash:      hash,
			DiskBytes: info.Size(),
			ModTime:   info.ModTime(),
		})
		return nil
	})
	return out, err
}

// UserDiskBytes returns total compressed on-disk bytes stored for ownerID.
func (s *Store) UserDiskBytes(ownerID string) (int64, error) {
	blobs, err := s.ListForUser(ownerID)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, b := range blobs {
		total += b.DiskBytes
	}
	return total, nil
}

// ListAll enumerates all persisted blobs across all owners in the content-addressed store.
func (s *Store) ListAll() ([]BlobInfo, error) {
	out, err := s.ListForUser(DefaultOwnerID)
	if err != nil {
		return nil, err
	}

	usersDir := filepath.Join(s.root, "users")
	entries, readErr := os.ReadDir(usersDir)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return out, nil
		}
		return nil, readErr
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		userBlobs, uErr := s.ListForUser(ent.Name())
		if uErr != nil {
			continue
		}
		out = append(out, userBlobs...)
	}
	return out, nil
}
