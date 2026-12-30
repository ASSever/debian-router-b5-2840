package network

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const igdPublished = "/run/debian-router-igd/owner.sock"

func igdRootPeer(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	err = raw.Control(func(fd uintptr) { peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	return err == nil && peer != nil && peer.Uid == 0
}

func igdStored() (*IGDPermissions, error) {
	m := StaticWANManager{statePath: staticWANStatePath}
	path := m.igdPath()
	raw, exists, _, err := readStaticWANFile(path)
	if err != nil || !exists {
		return nil, err
	}
	group, err := profileAgentGroup()
	if err != nil {
		return nil, err
	}
	access, err := profileFile(path, group, nil, false)
	var p IGDPermissions
	if err != nil || access.Mode != 0600 || ownerJSON(raw, &p, "client_a", "client_b") != nil {
		return nil, errIGDPolicy
	}
	return &p, nil
}

// The installed agent only connects to a root-owned Unix socket. It never
// enters the service's namespaces or executes a caller-supplied command.
func IGDPanel(ctx context.Context, change *IGDChange) (IGDView, error) {
	var result IGDView
	if change != nil && !change.Valid() {
		return result, errIGDPolicy
	}
	dir, err := os.Lstat(filepath.Dir(igdPublished))
	if os.IsNotExist(err) && change == nil {
		result.State = "offline"
		err = igdStable(func() error {
			var e error
			result.Permissions, e = igdStored()
			return e
		})
		return result, err
	}
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 || dir.Sys().(*syscall.Stat_t).Uid != 0 {
		return result, errIGDScope
	}
	st, err := os.Lstat(igdPublished)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return result, errIGDScope
	}
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", igdPublished)
	if err != nil {
		return result, err
	}
	defer c.Close()
	conn := c.(*net.UnixConn)
	if !igdRootPeer(conn) || conn.SetDeadline(time.Now().Add(4*time.Second)) != nil {
		return result, errIGDScope
	}
	cmd := IGDChange{Action: "status"}
	if change != nil {
		cmd = *change
	}
	if json.NewEncoder(c).Encode(cmd) != nil || conn.CloseWrite() != nil ||
		json.NewDecoder(io.LimitReader(c, 8192)).Decode(&result) != nil {
		return result, errIGDScope
	}
	switch result.State {
	case "off", "active", "paused", "conflict":
		return result, nil
	default:
		return IGDView{}, errIGDScope
	}
}

// Only the explicitly started isolated owner has this controller. Listener
// lifetime is separate from permissions. An imported file cannot start IGD.
type igdPanel struct {
	ctx        context.Context
	generation string
	cancel     context.CancelFunc
	done       chan struct{}
}

func (s *igdRuntime) startWorker() error {
	p := s.panel
	ctx, cancel := context.WithCancel(p.ctx)
	p.cancel = cancel
	ready := make(chan struct{})
	done := make(chan struct{})
	p.done = done
	go func() {
		defer close(done)
		_ = igdChannel(ctx, s, nil, ready)
		if ctx.Err() == nil {
			s.stop()
		}
	}()
	select {
	case <-ready:
		return nil
	case <-done:
	case <-time.After(time.Second):
	}
	cancel()
	return errIGDScope
}

func (s *igdRuntime) panelView(permissions *IGDPermissions) IGDView {
	state := "active"
	if s.paused {
		state = "off"
		if s.panel.cancel != nil {
			state = "paused"
		}
	}
	data, _ := json.Marshal(permissions)
	rev := fmt.Sprintf("%x", sha256.Sum256([]byte(s.panel.generation+state+string(data))))
	grants := slices.Collect(maps.Values(s.registry.grants))
	return IGDView{State: state, Revision: rev, Permissions: permissions, Grants: grants, Now: time.Now().UTC()}
}

func (s *igdRuntime) syncPermissions(p *IGDPermissions) {
	for ip := range s.registry.owners {
		s.disabled[ip] = !p.allowed(ip)
	}
}

func igdSavePermissions(q IGDChange, before *IGDPermissions) (*IGDPermissions, error) {
	m := StaticWANManager{statePath: staticWANStatePath}
	if q.Action == "reset" {
		if before == nil {
			return nil, errIGDPolicy
		}
		return nil, removeRegularFile(m.igdPath())
	}
	var next IGDPermissions
	if before != nil {
		next = *before
	}
	allow := q.Action == "allow"
	if q.Device == "a" {
		next.ClientA = allow
	} else {
		next.ClientB = allow
	}
	if before != nil && *before == next || before == nil && !allow {
		return nil, errIGDPolicy
	}
	group, err := profileAgentGroup()
	if err != nil {
		return nil, err
	}
	data, _ := json.Marshal(next)
	return &next, writeAtomicGroup(m.igdPath(), data, 0600, int(group))
}

// The owner holds its gate and either a read lock for a pure snapshot or
// the exclusive network lock for one mutation. No RPC inside a write lock.
func (s *igdRuntime) panelOperation(q IGDChange) (IGDView, error) {
	var result IGDView
	before, err := igdStored()
	if err != nil {
		return result, err
	}
	if err = s.check(); err != nil {
		return result, err
	}
	view := s.panelView(before)
	if q.Action == "status" {
		for _, g := range view.Grants {
			if !before.allowed(g.Source) || time.Until(g.Expires) <= igdApplyBudget ||
				!igdCheckBinding(g.Source, g.Owner, g.Expires, false) {
				return result, errIGDPolicy
			}
		}
		return view, nil
	}
	if !q.Valid() || q.Revision != view.Revision {
		return IGDView{State: "conflict"}, nil
	}
	switch q.Action {
	case "enable":
		if view.State != "off" || before == nil || !before.ClientA && !before.ClientB || len(s.registry.grants) != 0 {
			return IGDView{State: "conflict"}, nil
		}
		s.syncPermissions(before)
		if err = s.startWorker(); err != nil {
			return result, err
		}
		s.paused = false
	case "allow", "deny", "reset":
		if q.Action == "reset" && view.State != "off" {
			return IGDView{State: "conflict"}, nil
		}
		after, err := igdSavePermissions(q, before)
		if err != nil {
			return result, err
		}
		actual, err := igdStored()
		if err != nil || !reflect.DeepEqual(actual, after) {
			return result, errIGDPolicy
		}
		before = actual
		s.syncPermissions(before)
		if !s.paused {
			if err = s.refresh(false); err != nil {
				return result, err
			}
		}
	case "revoke":
		if s.paused {
			return IGDView{State: "conflict"}, nil
		}
		next := maps.Clone(s.registry.grants)
		maps.DeleteFunc(next, func(_ igdKey, g igdGrant) bool { return g.ID == q.ID && time.Now().Before(g.Expires) })
		if len(next) == len(s.registry.grants) {
			return IGDView{State: "conflict"}, nil
		}
		s.syncPermissions(before)
		igdRetire(next, time.Now())
		if err = s.commit(next); err != nil {
			return result, err
		}
		s.registry.grants = next
	default:
		return result, errIGDPolicy
	}
	if err = s.check(); err != nil {
		return result, err
	}
	s.panel.generation = rand.Text()
	return s.panelView(before), nil
}

func (s *igdRuntime) panelCommand(q IGDChange) IGDView {
	s.mu.Lock()
	var view IGDView
	call := func() error {
		var err error
		view, err = s.panelOperation(q)
		return err
	}
	var err error
	if q == (IGDChange{Action: "status"}) {
		err = igdStable(call)
	} else if q.Valid() && q.Action == "disable" {
		// Emergency shutdown only needs the owner's own gate. Never wait
		// behind an installer, a backup or a pending network decision.
		permissions, readErr := igdStored()
		view = s.panelView(permissions)
		if readErr == nil && (view.State == "off" || q.Revision != view.Revision) {
			view = IGDView{State: "conflict"}
		} else {
			s.withdraw()
			s.panel.cancel = nil
			s.panel.generation = rand.Text()
			view = s.panelView(permissions)
			if readErr != nil || s.kernel.inspect(nil) != nil {
				err = errIGDScope
			}
		}
	} else if q.Valid() {
		err = withInstalledNetworkLock(func() error {
			return withFileLockMode(wanLockPath(staticWANStatePath), syscall.LOCK_EX|syscall.LOCK_NB, func() error {
				if err := requireStableNetwork(staticWANStatePath); err != nil {
					return err
				}
				if RestoredNetworkHeld() {
					return ErrStaticWANPending
				}
				return call()
			})
		})
		if err != nil && !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, ErrStaticWANPending) {
			s.withdraw()
		}
	} else {
		err = errIGDPolicy
	}
	done := s.panel.done
	s.mu.Unlock()
	if err != nil {
		return IGDView{}
	}
	if view.State == "off" && q.Action == "disable" && done != nil {
		select {
		case <-done:
		case <-time.After(time.Second):
			s.stop()
			return IGDView{}
		}
	}
	return view
}
