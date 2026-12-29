//go:build windows

package syncsvc

func queryDiskUsage(_ string) DiskUsage {
	return DiskUsage{}
}
