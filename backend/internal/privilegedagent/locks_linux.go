package privilegedagent

import (
	"os"
	"syscall"
)

// F_GETLK observes package manager locks without ever acquiring them.
func packageLocks() *bool {
	busy := false
	for _, path := range []string{"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock"} {
		file, err := os.Open(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil
		}
		lock := syscall.Flock_t{Type: syscall.F_WRLCK}
		err = syscall.FcntlFlock(file.Fd(), syscall.F_GETLK, &lock)
		file.Close()
		if err != nil {
			return nil
		}
		if lock.Type != syscall.F_UNLCK {
			busy = true
			break
		}
	}
	return &busy
}
