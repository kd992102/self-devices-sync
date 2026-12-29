//go:build !windows

package syncsvc

import "golang.org/x/sys/unix"

func queryDiskUsage(path string) DiskUsage {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return DiskUsage{}
	}
	blockSize := uint64(st.Bsize)
	total := st.Blocks * blockSize
	avail := st.Bavail * blockSize
	free := st.Bfree * blockSize
	var used uint64
	if total >= free {
		used = total - free
	}
	var pct float64
	if total > 0 {
		pct = float64(used) * 100 / float64(total)
	}
	return DiskUsage{
		TotalBytes:     int64(total),
		UsedBytes:      int64(used),
		AvailableBytes: int64(avail),
		UsedPercent:    pct,
	}
}
