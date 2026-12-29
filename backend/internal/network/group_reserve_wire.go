package network

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

var groupTargets = [2]netip.Addr{netip.MustParseAddr("198.51.100.108"), netip.MustParseAddr("2001:db8:99::108")}

type groupWorker struct {
	port int
	exit [2]netip.Addr
	cmd  *exec.Cmd
	done chan struct{}
}

func (w *groupWorker) live() bool {
	if w == nil {
		return false
	}
	select {
	case <-w.done:
		return false
	default:
		return true
	}
}

func (w *groupWorker) stop() {
	if w.live() {
		_ = w.cmd.Process.Kill()
		<-w.done
	}
}

func launchGroupWorker(s proxy.Server, cert string) (*groupWorker, error) {
	slot := 0
	switch s.Host {
	case "198.18.11.2":
		slot = 1
	case "198.18.12.2":
		slot = 2
	case "198.18.13.2":
		slot = 3
	default:
		return nil, errGroup
	}
	if s.Port != 24197 {
		return nil, errGroup
	}
	w := &groupWorker{port: 27100 + slot*10, done: make(chan struct{}), exit: [2]netip.Addr{
		netip.MustParseAddr(fmt.Sprintf("198.18.2%d.1", slot)), netip.MustParseAddr(fmt.Sprintf("2001:db8:2%d::1", slot))}}
	config, err := proxy.ReserveWorker(s, cert, w.port, groupTargets)
	if err != nil {
		return nil, errGroup
	}
	command := func(ctx context.Context, action string) *exec.Cmd {
		c := exec.CommandContext(ctx, proxy.InstalledSingBox(), action, "-c", "stdin")
		c.Stdin = bytes.NewReader(config)
		c.Dir = "/"
		c.Env = []string{"HOME=/nonexistent"}
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}, Pdeathsig: syscall.SIGKILL}
		return c
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if command(ctx, "check").Run() != nil {
		return nil, errGroup
	}
	w.cmd = command(context.Background(), "run")
	started := make(chan error, 1)
	go func() {
		// Pdeathsig follows the creating thread, not merely the parent PID.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(w.done)
		err := w.cmd.Start()
		started <- err
		if err == nil {
			_ = w.cmd.Wait()
		}
	}()
	if <-started != nil {
		return nil, errGroup
	}
	for w.live() && ctx.Err() == nil {
		if w.ownsListeners() {
			return w, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	w.stop()
	return nil, errGroup
}

// A TCP connect would open an upstream tunnel before the first probe. Bind
// readiness to all eight kernel sockets of this child, not a local port alone.
func (w *groupWorker) ownsListeners() bool {
	dir := "/proc/" + strconv.Itoa(w.cmd.Process.Pid) + "/fd/"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	inodes := map[string]bool{}
	for _, entry := range entries {
		link, err := os.Readlink(dir + entry.Name())
		if err == nil {
			inodes[link] = true
		}
	}
	for _, proto := range []string{"tcp", "udp"} {
		raw, err := os.ReadFile("/proc/net/" + proto)
		if err != nil {
			return false
		}
		var ready [4]bool
		for _, row := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(row)
			if len(fields) < 10 || !inodes["socket:["+fields[9]+"]"] || proto == "tcp" && fields[3] != "0A" {
				continue
			}
			for i := range ready {
				if fields[1] == fmt.Sprintf("0100007F:%04X", w.port+i) {
					ready[i] = true
				}
			}
		}
		if ready != [4]bool{true, true, true, true} {
			return false
		}
	}
	return true
}

func (w *groupWorker) addr(index int) string { return "127.0.0.1:" + strconv.Itoa(w.port+index) }

func (w *groupWorker) probe(lane int, roots *x509.CertPool) string {
	if !w.live() {
		return "stopped"
	}
	family := lane % 2
	row := healthResult{Protocol: "tcp", Service: "tls"}
	if lane >= 2 {
		row.Protocol = "udp"
		row.Service = "echo"
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, row.Protocol+"4", w.addr(family))
	if err != nil {
		return "connect"
	}
	defer conn.Close()
	until, _ := ctx.Deadline()
	if conn.SetDeadline(until) != nil {
		return "local"
	}
	outcome, _ := verifyHealthWire(ctx, conn, row, groupTargets[family], w.exit[family], roots)
	return outcome
}

type groupObservation struct {
	generation uint64
	start      int64
	outcomes   map[int][4]string
}

func (r groupObservation) collect(workers map[int]*groupWorker, roots *x509.CertPool, ready chan<- groupObservation) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	for id, w := range workers {
		for lane := range 4 {
			wg.Go(func() {
				outcome := w.probe(lane, roots)
				mu.Lock()
				defer mu.Unlock()
				v := r.outcomes[id]
				v[lane] = outcome
				r.outcomes[id] = v
			})
		}
	}
	wg.Wait()
	ready <- r
}

// Only the agent's front door is reachable from client links. A blocked
// decision never opens a connection. Workers have no direct fallback.
func (s *groupSession) backend(peer netip.Addr, family int, protocol string) net.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	target := s.profile.ResolveNumeric(peer, groupTargets[family], protocol)
	for _, g := range s.profile.Groups {
		if target != "group:"+g.Name {
			continue
		}
		id := g.Selected
		if g.Name == s.name {
			id = s.selected()
		}
		w := s.workers[id]
		if !w.live() {
			return nil
		}
		c, err := net.DialTimeout(protocol+"4", w.addr(2+family), 150*time.Millisecond)
		if err != nil {
			return nil
		}
		return c
	}
	return nil
}

func (s *groupSession) listeners() (func(), error) {
	var sockets []io.Closer
	closeAll := func() {
		for _, c := range sockets {
			c.Close()
		}
	}
	slots := make(chan struct{}, 64)
	for family, addr := range []string{"198.18.0.1:9204", "[2001:db8:10::1]:9204"} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			closeAll()
			return nil, errGroup
		}
		sockets = append(sockets, l)
		u, err := net.ListenPacket("udp", addr)
		if err != nil {
			closeAll()
			return nil, errGroup
		}
		sockets = append(sockets, u)
		go func() {
			for {
				client, err := l.Accept()
				if err != nil {
					return
				}
				select {
				case slots <- struct{}{}:
				default:
					client.Close()
					continue
				}
				go func() {
					defer func() { <-slots }()
					defer client.Close()
					remote := s.backend(client.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(), family, "tcp")
					if remote == nil {
						return
					}
					defer remote.Close()
					limit := time.Now().Add(2 * time.Minute)
					client.SetDeadline(limit)
					remote.SetDeadline(limit)
					go func() { io.Copy(remote, client); remote.(*net.TCPConn).CloseWrite() }()
					io.Copy(client, remote)
				}()
			}
		}()
		go func() {
			for {
				buf := make([]byte, 65536)
				n, peer, err := u.ReadFrom(buf)
				if err != nil {
					return
				}
				select {
				case slots <- struct{}{}:
				default:
					continue
				}
				go func() {
					defer func() { <-slots }()
					remote := s.backend(peer.(*net.UDPAddr).AddrPort().Addr(), family, "udp")
					if remote == nil {
						return
					}
					defer remote.Close()
					remote.SetDeadline(time.Now().Add(2 * time.Second))
					if _, err := remote.Write(buf[:n]); err != nil {
						return
					}
					size, err := remote.Read(buf)
					if err == nil {
						u.WriteTo(buf[:size], peer)
					}
				}()
			}
		}()
	}
	return closeAll, nil
}
