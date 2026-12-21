package monitor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func deviceDialer(device string) net.Dialer {
	if device == "" {
		return net.Dialer{}
	}
	return net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), device) }); err != nil {
			return err
		}
		return bindErr
	}}
}

// Linux ping datagrams use ping_group_range. Never fall back to a raw socket.
func echo(ctx context.Context, device string, ip netip.Addr) error {
	family, proto, request, reply := unix.AF_INET, unix.IPPROTO_ICMP, byte(8), byte(0)
	if ip.Is6() {
		family, proto, request, reply = unix.AF_INET6, unix.IPPROTO_ICMPV6, 128, 129
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "ping")
	defer f.Close()
	if device != "" {
		if err := unix.BindToDevice(fd, device); err != nil {
			return err
		}
	}
	var peer unix.Sockaddr
	if ip.Is4() {
		peer = &unix.SockaddrInet4{Addr: ip.As4()}
	} else {
		peer = &unix.SockaddrInet6{Addr: ip.As16()}
	}
	if err := unix.Connect(fd, peer); err != nil {
		return err
	}
	c, err := net.FileConn(f)
	if err != nil {
		return err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	msg := make([]byte, 24)
	msg[0] = request
	if _, err = rand.Read(msg[6:]); err != nil {
		return err
	}
	if _, err = c.Write(msg); err != nil {
		return err
	}
	var buf [64]byte
	n, err := c.Read(buf[:])
	if err != nil {
		return err
	}
	if n != len(msg) || buf[0] != reply || buf[1] != 0 || !bytes.Equal(buf[6:n], msg[6:]) {
		return errors.New("invalid echo reply")
	}
	return nil
}

// Listen exposes an immutable snapshot to the root agent. systemd owns the
// runtime directory lifecycle, including removal after a daemon crash.
func (s *Scheduler) Listen(dir string) (func(), error) {
	path := filepath.Join(dir, "status.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0622); err != nil {
		listener.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			if rootPeer(c) {
				s.serve(c)
			}
			c.Close()
		}
	}()
	return func() { listener.Close() }, nil
}

func rootPeer(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	err = raw.Control(func(fd uintptr) { peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	return err == nil && peer != nil && peer.Uid == 0
}

func (s *Scheduler) serve(c *net.UnixConn) {
	if c.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return
	}
	var req struct{ Change *Change }
	decoder := json.NewDecoder(io.LimitReader(c, 16384))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || decoder.Decode(new(any)) != io.EOF {
		return
	}
	if req.Change != nil {
		code := s.save(*req.Change)
		_ = json.NewEncoder(c).Encode(struct {
			Error  string
			Config *Config
		}{code, s.current.Load()})
		return
	}
	if snapshot := s.report.Load(); snapshot != nil {
		report := *snapshot
		if cfg := s.current.Load(); cfg != nil && cfg.Revision() != report.Revision {
			report.Config = *cfg
			report.Revision = cfg.Revision()
			report.Stale = true
			report.Quality = map[string]Quality{}
		}
		_ = json.NewEncoder(c).Encode(report)
	}
}
