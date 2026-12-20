//go:build !linux

package monitor

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
)

var errUnsupported = errors.New("device probes require Linux")

func deviceDialer(device string) net.Dialer {
	if device == "" {
		return net.Dialer{}
	}
	return net.Dialer{Control: func(string, string, syscall.RawConn) error { return errUnsupported }}
}
func echo(context.Context, string, netip.Addr) error { return errUnsupported }
func (s *Scheduler) Listen(string) (func(), error)   { return nil, errUnsupported }
