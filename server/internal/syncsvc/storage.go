package syncsvc

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"

	"obsidian-sync-server/internal/metastore"
)

type DiskUsage struct {
	TotalBytes     int64   `json:"total_bytes"`
	UsedBytes      int64   `json:"used_bytes"`
	AvailableBytes int64   `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

type ServiceStorage struct {
	DBBytes         int64 `json:"db_bytes"`
	BlobsBytes      int64 `json:"blobs_bytes"`
	BlobCount       int   `json:"blob_count"`
	GitMirrorsBytes int64 `json:"git_mirrors_bytes"`
	TotalBytes      int64 `json:"total_bytes"`
}

type VaultStorage struct {
	OwnerUserID    string `json:"owner_user_id,omitempty"`
	VaultID        string `json:"vault_id"`
	CurrentBytes   int64  `json:"current_bytes"`
	BlobsDiskBytes int64  `json:"blobs_disk_bytes"`
	GitMirrorBytes int64  `json:"git_mirror_bytes"`
	TotalDiskBytes int64  `json:"total_disk_bytes"`
}

type UserStorageSummary struct {
	UserID       string  `json:"user_id"`
	Email        string  `json:"email"`
	BlobsBytes   int64   `json:"blobs_bytes"`
	BlobCount    int     `json:"blob_count"`
	QuotaBytes   int64   `json:"quota_bytes"`
	UsedPercent  float64 `json:"used_percent"`
}

type StorageStats struct {
	Disk    DiskUsage                     `json:"disk"`
	Service ServiceStorage                `json:"service"`
	Vaults  map[string]VaultStorage       `json:"vaults"`
	Users   map[string]UserStorageSummary `json:"users,omitempty"`
}

type UserStorageStats struct {
	UserID      string                  `json:"user_id"`
	BlobsBytes  int64                   `json:"blobs_bytes"`
	BlobCount   int                     `json:"blob_count"`
	QuotaBytes  int64                   `json:"quota_bytes"`
	UsedPercent float64                 `json:"used_percent"`
	Vaults      map[string]VaultStorage `json:"vaults"`
}

func fileSizeIfExists(path string) int64 {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return 0
	}
	return info.Size()
}

func dirDiskUsage(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, statErr := d.Info(); statErr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

func gitMirrorVaultDir(dataDir, ownerUserID, vaultID string) string {
	gitRoot := filepath.Join(dataDir, "git-mirror")
	if ownerUserID == "" || ownerUserID == metastore.DefaultOwnerID {
		return filepath.Join(gitRoot, vaultID)
	}
	return filepath.Join(gitRoot, "users", ownerUserID, vaultID)
}

func vaultStatsKey(ownerUserID, vaultID string, multiUser bool) string {
	if !multiUser && (ownerUserID == "" || ownerUserID == metastore.DefaultOwnerID) {
		return vaultID
	}
	return ownerUserID + "/" + vaultID
}

// GetStorageStats computes host filesystem usage, service-level disk breakdown,
// per-user quota usage, and per-vault storage usage.
func (s *Service) GetStorageStats(ctx context.Context, dataDir string) (*StorageStats, error) {
	allVaults, err := s.meta.ListAllVaults(ctx, true)
	if err != nil {
		return nil, err
	}
	allUsers, err := s.meta.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	currentByVault, hashesByVault, err := s.meta.VaultStorageMeta(ctx, "")
	if err != nil {
		return nil, err
	}
	allBlobs, err := s.blobs.ListAll()
	if err != nil {
		return nil, err
	}

	blobDiskByKey := make(map[metastore.OwnerBlobKey]int64, len(allBlobs))
	userBlobBytes := make(map[string]int64)
	userBlobCount := make(map[string]int)
	var totalBlobsBytes int64
	for _, b := range allBlobs {
		blobDiskByKey[metastore.OwnerBlobKey{OwnerUserID: b.OwnerID, Hash: b.Hash}] = b.DiskBytes
		userBlobBytes[b.OwnerID] += b.DiskBytes
		userBlobCount[b.OwnerID]++
		totalBlobsBytes += b.DiskBytes
	}

	dbBytes := fileSizeIfExists(filepath.Join(dataDir, "sync.db")) +
		fileSizeIfExists(filepath.Join(dataDir, "sync.db-wal")) +
		fileSizeIfExists(filepath.Join(dataDir, "sync.db-shm"))

	multiUser := len(allUsers) > 1
	var totalGitBytes int64
	vaultStats := make(map[string]VaultStorage, len(allVaults))

	for _, v := range allVaults {
		ref := metastore.VaultRef{OwnerUserID: v.OwnerUserID, VaultID: v.VaultID}
		var vBlobBytes int64
		for _, h := range hashesByVault[ref] {
			vBlobBytes += blobDiskByKey[metastore.OwnerBlobKey{OwnerUserID: v.OwnerUserID, Hash: h}]
		}
		vGitBytes := dirDiskUsage(gitMirrorVaultDir(dataDir, v.OwnerUserID, v.VaultID))
		totalGitBytes += vGitBytes

		vs := VaultStorage{
			OwnerUserID:    v.OwnerUserID,
			VaultID:        v.VaultID,
			CurrentBytes:   currentByVault[ref],
			BlobsDiskBytes: vBlobBytes,
			GitMirrorBytes: vGitBytes,
			TotalDiskBytes: vBlobBytes + vGitBytes,
		}
		vaultStats[vaultStatsKey(v.OwnerUserID, v.VaultID, multiUser)] = vs
		if v.OwnerUserID == metastore.DefaultOwnerID && multiUser {
			// Also populate plain vaultID for single-user backward-compat UI lookups if unambiguous.
			if _, exists := vaultStats[v.VaultID]; !exists {
				vaultStats[v.VaultID] = vs
			}
		}
	}

	userStats := make(map[string]UserStorageSummary, len(allUsers))
	for _, u := range allUsers {
		used := userBlobBytes[u.ID]
		var pct float64
		if u.QuotaBytes > 0 {
			pct = float64(used) * 100.0 / float64(u.QuotaBytes)
		}
		userStats[u.ID] = UserStorageSummary{
			UserID:      u.ID,
			Email:       u.Email,
			BlobsBytes:  used,
			BlobCount:   userBlobCount[u.ID],
			QuotaBytes:  u.QuotaBytes,
			UsedPercent: pct,
		}
	}

	return &StorageStats{
		Disk: queryDiskUsage(dataDir),
		Service: ServiceStorage{
			DBBytes:         dbBytes,
			BlobsBytes:      totalBlobsBytes,
			BlobCount:       len(allBlobs),
			GitMirrorsBytes: totalGitBytes,
			TotalBytes:      dbBytes + totalBlobsBytes + totalGitBytes,
		},
		Vaults: vaultStats,
		Users:  userStats,
	}, nil
}

// GetUserStorageStats returns storage & quota statistics scoped strictly to one user.
func (s *Service) GetUserStorageStats(ctx context.Context, ownerUserID, dataDir string) (*UserStorageStats, error) {
	owner := normalizeOwner(ownerUserID)
	u, err := s.meta.GetUserByID(ctx, owner)
	if err != nil {
		return nil, err
	}
	vaults, err := s.meta.ListVaultsForUser(ctx, owner, true)
	if err != nil {
		return nil, err
	}
	currentByVault, hashesByVault, err := s.meta.VaultStorageMeta(ctx, owner)
	if err != nil {
		return nil, err
	}
	blobs, err := s.blobs.ListForUser(owner)
	if err != nil {
		return nil, err
	}

	blobDiskByHash := make(map[string]int64, len(blobs))
	var totalBlobsBytes int64
	for _, b := range blobs {
		blobDiskByHash[b.Hash] = b.DiskBytes
		totalBlobsBytes += b.DiskBytes
	}

	vaultStats := make(map[string]VaultStorage, len(vaults))
	for _, v := range vaults {
		ref := metastore.VaultRef{OwnerUserID: owner, VaultID: v.VaultID}
		var vBlobBytes int64
		for _, h := range hashesByVault[ref] {
			vBlobBytes += blobDiskByHash[h]
		}
		vGitBytes := dirDiskUsage(gitMirrorVaultDir(dataDir, owner, v.VaultID))
		vaultStats[v.VaultID] = VaultStorage{
			OwnerUserID:    owner,
			VaultID:        v.VaultID,
			CurrentBytes:   currentByVault[ref],
			BlobsDiskBytes: vBlobBytes,
			GitMirrorBytes: vGitBytes,
			TotalDiskBytes: vBlobBytes + vGitBytes,
		}
	}

	var pct float64
	if u.QuotaBytes > 0 {
		pct = float64(totalBlobsBytes) * 100.0 / float64(u.QuotaBytes)
	}

	return &UserStorageStats{
		UserID:      owner,
		BlobsBytes:  totalBlobsBytes,
		BlobCount:   len(blobs),
		QuotaBytes:  u.QuotaBytes,
		UsedPercent: pct,
		Vaults:      vaultStats,
	}, nil
}
