//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func bindLANDevice(_ string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return errors.New("LAN HTTPS is only available on Linux")
	}
}
