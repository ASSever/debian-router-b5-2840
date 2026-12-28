package managed

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// OfflineCredential validates the owner before the typed reader may use
// an existing reference. Never embed credentials in a transaction image.
func OfflineCredential(dir, key string) (string, error) {
	info, err := os.Lstat(dir)
	if err != nil || info.Mode() != os.ModeDir|0700 {
		return "", os.ErrPermission
	}
	owner := info.Sys().(*syscall.Stat_t)
	path := filepath.Join(dir, "secret-"+key)
	f, err := os.Lstat(path)
	if err != nil || f.Mode() != 0600 || f.Size() > Limit {
		return "", os.ErrPermission
	}
	stat := f.Sys().(*syscall.Stat_t)
	if stat.Nlink != 1 || stat.Uid != owner.Uid || stat.Gid != owner.Gid {
		return "", os.ErrPermission
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}
