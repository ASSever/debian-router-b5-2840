package metrics

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

func lockCollector(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "metrics.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
