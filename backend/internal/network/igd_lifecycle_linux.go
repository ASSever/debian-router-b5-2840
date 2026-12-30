package network

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const igdControl = "/run/b5-igd/owner.sock"

// One gate for SOAP, administrative decisions and maintenance. Never
// acquire the host's network lock for writing from the test service.
type igdRuntime struct {
	panel    *igdPanel
	mu       sync.Mutex
	kernel   igdKernel
	registry *igdRegistry
	disabled map[string]bool
	paused   bool
	stop     context.CancelFunc
}

type igdCommand struct {
	Action string `json:"action"`
	ID     string `json:"id,omitempty"`
	Source string `json:"source,omitempty"`
}

type igdSnapshot struct {
	State    string          `json:"state"`
	Grants   []igdGrant      `json:"grants"`
	Disabled map[string]bool `json:"disabled"`
	Now      time.Time       `json:"now"`
}

var errIGDBusy = errors.New("network or installer lock busy")

func igdStable(fn func() error) error {
	// Backup and metrics readers can hold either lock. Retry only lock
	// contention, never a pending transaction or a callback already entered.
	deadline := time.Now().Add(220 * time.Millisecond)
	for {
		entered := false
		err := withInstalledNetworkLock(func() error {
			return withExistingLock(wanLockPath(staticWANStatePath), func() error {
				entered = true
				if err := requireStableNetwork(staticWANStatePath); err != nil {
					return err
				}
				return fn()
			})
		})
		if entered || !errors.Is(err, ErrStaticWANPending) {
			return err
		}
		if time.Now().After(deadline) {
			return errIGDBusy
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A failed readback or a missing prerequisite never leads to a blind
// re-install. Withdraw all temporary grants and require a fresh decision.
func (s *igdRuntime) withdraw() {
	s.paused = true
	if s.panel != nil && s.panel.cancel != nil {
		s.panel.cancel()
	}
	clear(s.registry.grants)
	if igdHandleID() != s.kernel.handle || igdUpdate(igdFlush) != nil || s.kernel.inspect(nil) != nil {
		s.stop()
	}
}

func (s *igdRuntime) check() error {
	if !s.kernel.ready() {
		return errIGDScope
	}
	return s.kernel.inspect(s.registry.grants)
}

func (s *igdRuntime) valid(g igdGrant) bool {
	return time.Until(g.Expires) > igdApplyBudget && !s.disabled[g.Source] && s.registry.owners[g.Source] == g.Owner &&
		s.registry.binding(g.Source, g.Owner, g.Expires)
}

func (s *igdRuntime) commit(next igdGrants) error {
	if err := s.kernel.commit(next); err != nil {
		return err
	}
	for _, g := range next {
		if !s.valid(g) {
			return errIGDPolicy
		}
	}
	return nil
}

// Do not try to renew a grant which can cross the cutoff between
// policy validation and readback. Leave one update window for each.
func igdRetire(grants igdGrants, now time.Time) {
	maps.DeleteFunc(grants, func(_ igdKey, g igdGrant) bool {
		return g.Expires.Sub(now) <= 2*igdApplyBudget
	})
}

func (s *igdRuntime) refresh(force bool) error {
	r := s.registry
	if s.panel != nil {
		p, err := igdStored()
		if err != nil {
			return err
		}
		s.syncPermissions(p)
	}
	if err := s.check(); err != nil {
		return err
	}
	next := maps.Clone(r.grants)
	maps.DeleteFunc(next, func(_ igdKey, g igdGrant) bool { return !s.valid(g) })
	igdRetire(next, time.Now())
	if !force && len(next) == len(r.grants) {
		return nil
	}
	if err := s.commit(next); err != nil {
		return err
	}
	r.grants = next
	return nil
}

func (s *igdRuntime) maintain(ctx context.Context) {
	ticker := time.NewTicker(igdTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.Lock()
			if !s.paused && len(s.registry.grants) > 0 {
				// Never refresh during contention. An unresolved hold expires
				// independently in the kernel. A real pending decision revokes now.
				if err := igdStable(func() error { return s.refresh(true) }); err != nil && !errors.Is(err, errIGDBusy) {
					s.withdraw()
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *igdRuntime) apply(q igdRequest, report *os.File) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.paused {
		return 501
	}
	if s.panel == nil && s.disabled[q.Source] {
		return 606
	}
	code := 501
	err := igdStable(func() error {
		if err := s.refresh(false); err != nil {
			return err
		}
		if s.disabled[q.Source] {
			code = 606
			return nil
		}
		code = s.registry.apply(q)
		if code != 0 {
			return nil
		}
		if err := s.check(); err != nil {
			return err
		}
		if report != nil {
			return igdReport(report, s.registry.grants)
		}
		return nil
	})
	if err != nil {
		if !errors.Is(err, errIGDBusy) {
			s.withdraw()
		}
		return 501
	}
	return code
}

func (s *igdRuntime) control(cmd igdCommand) igdSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	failure := igdSnapshot{State: "unavailable"}
	r := s.registry
	switch cmd.Action {
	case "status":
		// Read only. The maintenance loop is independent of panel requests.
		if cmd.ID != "" || cmd.Source != "" {
			return failure
		}
		// A paused owner can attest to an empty table even when the WAN
		// is unavailable. Resuming still requires the complete scope check.
		if s.paused {
			if len(r.grants) != 0 || s.kernel.inspect(nil) != nil {
				return failure
			}
		} else if igdStable(s.check) != nil {
			return failure
		}
		for _, g := range r.grants {
			if time.Until(g.Expires) <= igdApplyBudget || !igdCheckBinding(g.Source, g.Owner, g.Expires, false) {
				return failure
			}
		}
	case "freeze":
		if cmd.ID != "" || cmd.Source != "" {
			return failure
		}
		s.withdraw()
		if s.kernel.inspect(nil) != nil {
			return failure
		}
	case "resume":
		if cmd.ID != "" || cmd.Source != "" || !s.paused || len(r.grants) != 0 || igdStable(s.check) != nil {
			return failure
		}
		s.paused = false
	case "deny", "allow", "revoke":
		if s.paused {
			return failure
		}
		next := maps.Clone(r.grants)
		switch cmd.Action {
		case "revoke":
			if cmd.ID == "" || cmd.Source != "" {
				return failure
			}
			maps.DeleteFunc(next, func(_ igdKey, g igdGrant) bool { return g.ID == cmd.ID && time.Now().Before(g.Expires) })
			if len(next) == len(r.grants) {
				return igdSnapshot{State: "stale"}
			}
		case "deny", "allow":
			if cmd.ID != "" || r.owners[cmd.Source] == "" {
				return failure
			}
			if cmd.Action == "deny" {
				maps.DeleteFunc(next, func(_ igdKey, g igdGrant) bool { return g.Source == cmd.Source })
			}
		}
		err := igdStable(func() error {
			if err := s.check(); err != nil {
				return err
			}
			igdRetire(next, time.Now())
			return s.commit(next)
		})
		if err != nil {
			s.withdraw()
			return failure
		}
		r.grants = next
		if cmd.Action == "deny" {
			s.disabled[cmd.Source] = true
		}
		if cmd.Action == "allow" {
			delete(s.disabled, cmd.Source)
		}
	default:
		return failure
	}
	state := "ready"
	if s.paused {
		state = "paused"
	}
	return igdSnapshot{state, slices.Collect(maps.Values(r.grants)), maps.Clone(s.disabled), time.Now().UTC()}
}

func (s *igdRuntime) admin(c *net.UnixConn) {
	defer c.Close()
	if c.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return
	}
	if !igdRootPeer(c) {
		return
	}
	limit := &io.LimitedReader{R: c, N: 513}
	dec := json.NewDecoder(limit)
	dec.DisallowUnknownFields()
	if s.panel != nil {
		var q IGDChange
		if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || limit.N == 0 {
			return
		}
		_ = json.NewEncoder(c).Encode(s.panelCommand(q))
		return
	}
	var cmd igdCommand
	if dec.Decode(&cmd) != nil || dec.Decode(new(any)) != io.EOF || limit.N == 0 {
		return
	}
	_ = json.NewEncoder(c).Encode(s.control(cmd))
}

func igdSocket(path string) (*net.UnixListener, error) {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 || dir.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errIGDScope
	}
	if path == igdPublished {
		pub, e := os.Stat("/proc/1/root" + filepath.Dir(path))
		if e != nil || !os.SameFile(dir, pub) {
			return nil, errIGDScope
		}
	}
	if old, err := os.Lstat(path); err == nil {
		if path == igdPublished {
			return nil, errIGDScope
		}
		if old.Mode()&os.ModeSocket == 0 || old.Sys().(*syscall.Stat_t).Uid != 0 {
			return nil, errIGDScope
		}
		// The caller already holds exclusive ownership of the new table.
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (s *igdRuntime) listen(l *net.UnixListener) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				s.stop()
			}
			return
		}
		s.admin(c)
	}
}

// Reserve a unique conntrack mark in this private /run across issuer
// restarts. A one-byte append is the reservation, even when the process
// dies before using it. The entire namespace and its conntrack die with
// the unit. This counter contains no leases or identities.
func igdNextMark() (uint32, error) {
	fd, err := unix.Open("/run/b5-igd/marks", unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_WRONLY|unix.O_CREAT|unix.O_APPEND, 0600)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Nlink != 1 || st.Size >= 0x7ffffffe {
		return 0, errIGDScope
	}
	if n, err := unix.Write(fd, []byte{0}); err != nil || n != 1 {
		return 0, errIGDScope
	}
	return 0x80000000 | uint32(st.Size+1), nil
}

// The independent process creates the exclusive table and owns cleanup
// before announcing its handle. Loss of the parent, including during
// startup, closes the pipe. A restart cannot inherit its grants.
func igdReaper(in io.Reader, out io.Writer) (result error) {
	signal.Ignore(syscall.SIGPIPE)
	handle := igdCreate()
	if handle == 0 {
		return errIGDScope
	}
	defer func() {
		if igdHandleID() != handle {
			result = errIGDScope
			return
		}
		if err := igdUpdate(fmt.Sprintf("delete table ip handle %d\n", handle)); err != nil {
			result = err
		}
	}()
	if err := binary.Write(out, binary.BigEndian, handle); err != nil {
		return err
	}
	_, err := io.Copy(io.Discard, in)
	return err
}

func igdWatch() (uint64, func() error, error) {
	cmd := exec.Command("/proc/self/exe", "igd-lease", "--cleanup")
	cmd.Env = []string{"LC_ALL=C"}
	pipe, err := cmd.StdinPipe()
	if err != nil {
		return 0, nil, err
	}
	ack, err := cmd.StdoutPipe()
	if err != nil {
		pipe.Close()
		return 0, nil, err
	}
	if err = cmd.Start(); err != nil {
		pipe.Close()
		return 0, nil, err
	}
	cleanup := func() error { _ = pipe.Close(); return cmd.Wait() }
	var handle uint64
	if binary.Read(ack, binary.BigEndian, &handle) != nil || handle == 0 {
		_ = cleanup()
		return 0, nil, errIGDScope
	}
	return handle, cleanup, nil
}
