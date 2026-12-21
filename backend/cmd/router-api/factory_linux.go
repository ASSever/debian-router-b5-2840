package main

import (
	"os"
	"os/exec"
	"syscall"
)

// Hold the installer lock as root. Only the API identity touches SQLite.
func launchFactory() error {
	if os.Geteuid() != 0 {
		return errFactory
	}
	lock, err := os.OpenFile("/run/lock/debian-router-install.lock", os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	for _, path := range []string{"/var/lib/debian-router-upgrade/pending", "/var/lib/debian-router-agent/restore-journal.json"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errFactory
		}
	}
	cmd := exec.Command("/usr/bin/systemd-run", "--quiet", "--pipe", "--collect", "--wait",
		"-p", "User=debian-router-api", "-p", "DynamicUser=yes", "-p", "StateDirectory=debian-router-b5-2840",
		"-p", "StateDirectoryMode=0700", "-p", "UMask=0077", "-p", "LimitCORE=0", "-p", "PrivateNetwork=yes",
		"-p", "ProtectSystem=strict", "-p", "NoNewPrivileges=yes", "-p", "RuntimeMaxSec=180",
		"/opt/debian-router-b5-2840/current/router-api", "factory-reset-console")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
