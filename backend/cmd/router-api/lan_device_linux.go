package main

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func bindLANDevice(device string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, socket syscall.RawConn) error {
		var bindErr error
		if err := socket.Control(func(fd uintptr) {
			bindErr = unix.BindToDevice(int(fd), device)
		}); err != nil {
			return err
		}
		return bindErr
	}
}
