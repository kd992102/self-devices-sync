package syncsvc

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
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
	VaultID        string `json:"vault_id"`
	CurrentBytes   int64  `json:"current_bytes"`
	BlobsDiskBytes int64  `json:"blobs_disk_bytes"`
	GitMirrorBytes int64  `json:"git_mirror_bytes"`
	TotalDiskBytes int64  `json:"total_disk_bytes"`
}

type StorageStats struct {
	Disk    DiskUsage               `json:"disk"`
	Service ServiceStorage          `json:"service"`
	Vaults  map[string]VaultStorage `json:"vaults"`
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

// GetStorageStats computes host filesystem usage, service-level disk breakdown,
// and per-vault storage usage (current raw size, history blobs disk size, and Git mirror disk size).
func (s *Service) GetStorageStats(ctx context.Context, dataDir string) (*StorageStats, error) {
	allVaults, err := s.meta.ListVaults(ctx, true)
	if err != nil {
		return nil, err
	}
	currentByVault, hashesByVault, err := s.meta.VaultStorageMeta(ctx)
	if err != nil {
		return nil, err
	}
	allBlobs, err := s.blobs.ListAll()
	if err != nil {
		return nil, err
	}

	blobDiskByHash := make(map[string]int64, len(allBlobs))
	var totalBlobsBytes int64
	for _, b := range allBlobs {
		blobDiskByHash[b.Hash] = b.DiskBytes
		totalBlobsBytes += b.DiskBytes
	}

	dbBytes := fileSizeIfExists(filepath.Join(dataDir, "sync.db")) +
		fileSizeIfExists(filepath.Join(dataDir, "sync.db-wal")) +
		fileSizeIfExists(filepath.Join(dataDir, "sync.db-shm"))

	gitRoot := filepath.Join(dataDir, "git-mirror")
	var totalGitBytes int64
	vaultStats := make(map[string]VaultStorage, len(allVaults))

	for _, v := range allVaults {
		var vBlobBytes int64
		for _, h := range hashesByVault[v.VaultID] {
			vBlobBytes += blobDiskByHash[h]
		}
		vGitBytes := dirDiskUsage(filepath.Join(gitRoot, v.VaultID))
		totalGitBytes += vGitBytes

		vaultStats[v.VaultID] = VaultStorage{
			VaultID:        v.VaultID,
			CurrentBytes:   currentByVault[v.VaultID],
			BlobsDiskBytes: vBlobBytes,
			GitMirrorBytes: vGitBytes,
			TotalDiskBytes: vBlobBytes + vGitBytes,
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
	}, nil
}
