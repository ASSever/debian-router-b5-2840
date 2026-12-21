// Package managed connects the root agent to a sandboxed optional service.
package managed

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

const Limit = 16 << 10

func Revision() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Save replaces one private file. The caller commits the reference to credentials last.
func Save(dir, name string, value any) error {
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(value)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	if d, e := os.Open(dir); e == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func decode(r io.Reader, v any) error {
	dec := json.NewDecoder(io.LimitReader(r, Limit))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid service message")
	}
	return nil
}

func Load(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return decode(f, v)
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

// Serve accepts only the root peer. The systemd runtime directory is not writable by other users.
func Serve[T any](ctx context.Context, run string, handle func(*T) any) error {
	path := filepath.Join(run, "control.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	defer l.Close()
	if err = os.Chmod(path, 0622); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for ctx.Err() == nil {
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		var change *T
		if rootPeer(c) && c.SetDeadline(time.Now().Add(8*time.Second)) == nil && decode(c, &change) == nil {
			_ = json.NewEncoder(c).Encode(handle(change))
		}
		c.Close()
	}
	return nil
}

func Exchange(ctx context.Context, run string, change, result any) error {
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "unix", filepath.Join(run, "control.sock"))
	if err != nil {
		return err
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(9 * time.Second)); err != nil {
		return err
	}
	if err = json.NewEncoder(c).Encode(change); err != nil {
		return err
	}
	if err = c.(*net.UnixConn).CloseWrite(); err != nil {
		return err
	}
	return decode(c, result)
}
