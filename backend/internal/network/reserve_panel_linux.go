//go:build linux

package network

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const reserveDirectory = "/run/debian-router-agent/group-reserve"
const reserveSocket = reserveDirectory + "/owner.sock"

func reservePeer(c *net.UnixConn, gid uint32) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var ok bool
	return raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		ok = e == nil && (gid == 0 && cred.Uid == 0 || gid != 0 && cred.Gid == gid)
	}) == nil && ok
}

// Read and write the socket off the group event loop. Only the owner may
// publish a new selection. A slow or abandoned reader cannot hold the lock.
func serveReserve(c *net.UnixConn, gid uint32, calls chan<- reserveCall, done <-chan struct{}) {
	defer c.Close()
	if !reservePeer(c, gid) {
		return
	}
	deadline := time.Now().Add(2 * time.Second)
	c.SetDeadline(deadline)
	var op [1]byte
	if _, err := io.ReadFull(c, op[:]); err != nil || op[0] > 1 {
		return
	}
	q, ok := DecodeReserveRequest(c, op[0] == 1)
	if !ok {
		return
	}
	call := reserveCall{request: q, result: make(chan ReserveResponse, 1)}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-timer.C:
		return
	case calls <- call:
	}
	select {
	case <-done:
	case <-timer.C:
	case result := <-call.result:
		json.NewEncoder(c).Encode(result)
	}
}

// Hold an exclusive lock on the dedicated directory for the lifetime of
// the listener. Only a refused, root-owned socket from a crashed instance
// can be reclaimed. Never unlink a live listener, symlink or regular file.
func claimReserveDirectory() (int, uint32, error) {
	fd, err := unix.Open(reserveDirectory, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, 0, errGroup
	}
	fail := func() (int, uint32, error) { unix.Close(fd); return -1, 0, errGroup }
	var d unix.Stat_t
	if unix.Fstat(fd, &d) != nil || d.Mode&07777 != 0750 || d.Uid != 0 || d.Gid == 0 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return fail()
	}
	var old unix.Stat_t
	if err := unix.Fstatat(fd, "owner.sock", &old, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if old.Mode&unix.S_IFMT != unix.S_IFSOCK || old.Uid != 0 || old.Gid != d.Gid || old.Mode&0777 != 0660 {
			return fail()
		}
		conn, err := net.DialTimeout("unix", reserveSocket, 250*time.Millisecond)
		if err == nil {
			conn.Close()
			return fail()
		}
		if !errors.Is(err, unix.ECONNREFUSED) || unix.Unlinkat(fd, "owner.sock", 0) != nil {
			return fail()
		}
	} else if err != unix.ENOENT {
		return fail()
	}
	return fd, d.Gid, nil
}

func openReservePanel() (<-chan reserveCall, func(), error) {
	fd, gid, err := claimReserveDirectory()
	if err != nil {
		return nil, nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: reserveSocket, Net: "unix"})
	if err != nil {
		unix.Close(fd)
		return nil, nil, errGroup
	}
	if os.Chown(reserveSocket, 0, int(gid)) != nil || os.Chmod(reserveSocket, 0660) != nil {
		l.Close()
		unix.Close(fd)
		return nil, nil, errGroup
	}
	done := make(chan struct{})
	calls := make(chan reserveCall)
	go func() {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			serveReserve(c, gid, calls, done)
		}
	}()
	return calls, func() { close(done); l.Close(); unix.Close(fd) }, nil
}

func SendReserve(ctx context.Context, q ReserveRequest) ReserveResponse {
	offline := ReserveResponse{Error: "reserve_offline"}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", reserveSocket)
	if err != nil {
		return offline
	}
	defer conn.Close()
	c := conn.(*net.UnixConn)
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	if !reservePeer(c, 0) {
		return offline
	}
	var op byte
	if q.Confirm {
		op = 1
	}
	if _, err := c.Write([]byte{op}); err != nil || json.NewEncoder(c).Encode(q) != nil || c.CloseWrite() != nil {
		return offline
	}
	var result ReserveResponse
	if json.NewDecoder(io.LimitReader(c, 65536)).Decode(&result) != nil {
		return offline
	}
	return result
}
