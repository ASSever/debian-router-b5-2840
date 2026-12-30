package network

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const igdTable = `create table ip b5_igd
add map ip b5_igd tcp_ports { type inet_service : ipv4_addr . inet_service; flags timeout; size 8; }
add map ip b5_igd udp_ports { type inet_service : ipv4_addr . inet_service; flags timeout; size 8; }
add map ip b5_igd tcp_ids { type inet_service : mark; flags timeout; size 8; }
add map ip b5_igd udp_ids { type inet_service : mark; flags timeout; size 8; }
add set ip b5_igd active { type mark; flags timeout; size 8; }
add chain ip b5_igd incoming { type nat hook prerouting priority -90; policy accept; }
add rule ip b5_igd incoming iifname "wan0" ip saddr 198.51.100.2 ip daddr 198.51.100.1 ct mark set tcp dport map @tcp_ids dnat ip to tcp dport map @tcp_ports
add rule ip b5_igd incoming iifname "wan0" ip saddr 198.51.100.2 ip daddr 198.51.100.1 ct mark set udp dport map @udp_ids dnat ip to udp dport map @udp_ports
add chain ip b5_igd guard { type filter hook forward priority -20; policy accept; }
add rule ip b5_igd guard ct mark @active meta mark set 0x40000000
`

func igdRun(path, input string, args ...string) ([]byte, error) {
	return igdRunUntil(time.Now().Add(time.Second), path, input, args...)
}

func igdRunUntil(deadline time.Time, path, input string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(input)
	return cmd.Output()
}

func igdUpdate(script string) error {
	_, err := igdRun("/usr/sbin/nft", script, "-f", "-")
	return err
}

func igdPeerNamespaces() (map[int]string, error) {
	raw, err := igdRun("/usr/bin/ip", "", "-j", "netns", "list")
	var ns []struct {
		Name string
		ID   *int
	}
	if err != nil || json.Unmarshal(raw, &ns) != nil || len(ns) != 5 {
		return nil, errIGDScope
	}
	peers := make(map[int]string)
	for _, entry := range ns {
		if entry.ID != nil {
			peers[*entry.ID] = entry.Name
		}
	}
	return peers, nil
}

func igdIsolated() bool {
	if runtime.GOARCH != "amd64" || os.Geteuid() != 0 || !healthNamespace("b5-igd") {
		return false
	}
	run, e := os.Stat("/run")
	host, f := os.Stat("/proc/1/root/run")
	peers, g := igdPeerNamespaces()
	if e != nil || f != nil || g != nil || run.Sys().(*syscall.Stat_t).Dev == host.Sys().(*syscall.Stat_t).Dev {
		return false
	}
	if _, err := igdInterface("lan0", igdLAN+"/24"); err != nil {
		return false
	}
	if _, err := igdInterface(igdWAN, igdExternal+"/24"); err != nil {
		return false
	}
	raw, err := igdRun("/usr/bin/ip", "", "-j", "-d", "link", "show")
	var links []struct {
		IfName, Master string
		Info           struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
		Peer *int `json:"link_netnsid"`
	}
	if err != nil || json.Unmarshal(raw, &links) != nil {
		return false
	}
	want := map[string]string{"lo": "", "lan0": "bridge", "wan0": "veth", "other0": "veth", "port1": "veth", "port2": "veth"}
	ends := map[string]string{"port1": "igd-a", "port2": "igd-b", "wan0": "igd-wan", "other0": "igd-unknown"}
	for _, link := range links {
		kind, ok := want[link.IfName]
		if !ok || kind != link.Info.Kind || kind == "veth" && (link.Peer == nil || peers[*link.Peer] != ends[link.IfName]) {
			return false
		}
		if strings.HasPrefix(link.IfName, "port") && link.Master != "lan0" {
			return false
		}
		delete(want, link.IfName)
	}
	return len(want) == 0 && igdSourceGuard()
}

// The allowlist is meaningful only on a bridge that prevents spoofing.
func igdSourceGuard() bool {
	raw, err := igdRun("/usr/sbin/nft", "", "-s", "list", "chain", "bridge", "source_guard", "incoming")
	if err != nil {
		return false
	}
	want := []string{"table bridge source_guard {", "chain incoming {", "type filter hook prerouting priority filter; policy accept;"}
	for i := range 2 {
		prefix := fmt.Sprintf(`iifname "port%d" `, i+1)
		mac := fmt.Sprintf("02:00:00:00:00:%d drop", i+10)
		ip := fmt.Sprintf("{ 0.0.0.0, 192.0.2.%d } drop", i+10)
		want = append(want, prefix+"ether saddr != "+mac, prefix+"arp saddr ether != "+mac, prefix+"arp saddr ip != "+ip, prefix+"ip saddr != "+ip)
	}
	want = append(want, "}", "}")
	return strings.Join(strings.Fields(string(raw)), " ") == strings.Join(want, " ")
}

// dnsmasq owns this file in the launcher's private /run. Require both a
// unique lease covering the requested term and a current LAN neighbour.
func igdBinding(source, mac string, until time.Time) bool {
	return igdCheckBinding(source, mac, until, true)
}

func igdCheckBinding(source, mac string, until time.Time, probe bool) bool {
	const path = "/run/b5-igd/leases"
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Size() > 4096 {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil || !igdLeaseMatches(string(data), source, mac, until) {
		return false
	}
	raw, err := igdRun("/usr/bin/ip", "", "-j", "neigh", "get", source, "dev", "lan0")
	var peers []struct {
		Dst, Dev, LLAddr string
		State            []string
	}
	if err != nil || json.Unmarshal(raw, &peers) != nil || len(peers) != 1 {
		return false
	}
	p := peers[0]
	if p.Dst != source || p.Dev != "lan0" || p.LLAddr != mac || len(p.State) != 1 {
		return false
	}
	switch p.State[0] {
	case "REACHABLE":
		return true
	case "STALE", "DELAY", "PROBE":
		if !probe {
			return false
		}
		// A cached record alone cannot prove current ownership. Ask only the
		// configured client on this bridge. Do not repair the neighbour table.
		out, err := igdRun("/usr/bin/busybox", "", "arping", "-f", "-c", "1", "-w", "1", "-I", "lan0", source)
		return err == nil && strings.Contains(strings.ToLower(string(out)), "reply from "+source+" ["+mac+"]")
	}
	return false
}

func igdLeaseMatches(data, source, mac string, until time.Time) bool {
	found := false
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 5 {
			return false
		}
		if fields[2] != source && fields[1] != mac {
			continue
		}
		expiry, err := strconv.ParseInt(fields[0], 10, 64)
		if found || fields[2] != source || fields[1] != mac || err != nil || !until.Before(time.Unix(expiry, 0)) {
			return false
		}
		found = true
	}
	return found
}

// The independent fixture expands ranges into one DNAT per port. Refuse
// an omitted, changed or additional rule, or a different rule format.
func igdStaticMatches(forwards []PortForward) bool {
	raw, err := igdRun("/usr/sbin/nft", "", "-s", "list", "chain", "ip", "fixture", "pre")
	if err != nil {
		return false
	}
	want := []string{"table ip fixture {", "chain pre {", "type nat hook prerouting priority dstnat; policy accept;", "}", "}"}
	for _, f := range forwards {
		if !f.active() {
			continue
		}
		if len(f.Sources) != 0 || f.Hairpin {
			return false
		}
		for _, proto := range strings.Split(f.Protocol, "+") {
			for i := range f.width() {
				want = append(want, fmt.Sprintf(`iifname "wan0" ip daddr %s %s dport %d dnat to %s:%d`, igdExternal, proto, int(f.WANPort)+i, f.LANAddress, int(f.LANPort)+i))
			}
		}
	}
	have := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for i := range have {
		have[i] = strings.TrimSpace(have[i])
	}
	slices.Sort(want)
	slices.Sort(have)
	return slices.Equal(have, want)
}

func igdStatic() (string, error) {
	raw, err := igdRun("/usr/sbin/nft", "", "-s", "list", "table", "ip", "fixture")
	return string(raw), err
}

type igdTableInfo struct {
	Table struct {
		Family, Name string
		Handle       uint64
	}
}

func (info igdTableInfo) id() uint64 {
	if info.Table.Family == "ip" && info.Table.Name == "b5_igd" {
		return info.Table.Handle
	}
	return 0
}

// Get the kernel handle from the CREATE acknowledgement itself. A separate
// lookup could identify a replacement table. If the acknowledgement is lost,
// stop before issuing grants and let the transient unit destroy its namespace.
func igdCreate() uint64 {
	raw, err := igdRun("/usr/sbin/nft", igdTable, "-j", "-a", "-e", "-f", "-")
	var data struct {
		Nftables []struct{ Create igdTableInfo }
	}
	if err != nil || json.Unmarshal(raw, &data) != nil || len(data.Nftables) == 0 {
		return 0
	}
	return data.Nftables[0].Create.id()
}

func igdHandleID() uint64 {
	raw, err := igdRun("/usr/sbin/nft", "", "-j", "-a", "list", "table", "ip", "b5_igd")
	var data struct{ Nftables []igdTableInfo }
	if err == nil && json.Unmarshal(raw, &data) == nil {
		for _, item := range data.Nftables {
			if id := item.id(); id != 0 {
				return id
			}
		}
	}
	return 0
}

// Only the unprivileged process sees HTTP or XML. Its channel belongs to
// this child alone. The parent treats every request as untrusted.
func igdWorker(in io.Reader, out io.Writer) error {
	var clients []string
	dec, enc := json.NewDecoder(in), json.NewEncoder(out)
	if dec.Decode(&clients) != nil || len(clients) == 0 {
		return errIGDPolicy
	}
	ep := igdEndpoint{clients: map[string]bool{}, ready: func() error { return enc.Encode("ready") }}
	for _, client := range clients {
		if client != igdClient && client != "192.0.2.11" {
			return errIGDPolicy
		}
		ep.clients[client] = true
	}
	var mu sync.Mutex
	ep.dispatch = func(q igdRequest) int {
		mu.Lock()
		defer mu.Unlock()
		var code int
		if enc.Encode(q) != nil || dec.Decode(&code) != nil {
			return 501
		}
		return code
	}
	// Linux clears the parent-death signal on a credential change. Monitor
	// hangup without consuming the reply stream, including when HTTP is idle.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		fd := []unix.PollFd{{Fd: 0}}
		for {
			if _, err := unix.Poll(fd, -1); err != unix.EINTR {
				cancel()
				return
			}
		}
	}()
	return ep.serve(ctx, 12*time.Minute)
}

func igdReport(out *os.File, grants igdGrants) error {
	data, err := json.Marshal(slices.Collect(maps.Values(grants)))
	if err != nil || len(data) >= 4096 {
		return errIGDPolicy
	}
	fd := int(out.Fd())
	if unix.SetNonblock(fd, true) != nil {
		return errIGDPolicy
	}
	n, err := unix.Write(fd, append(data, '\n'))
	if err != nil || n != len(data)+1 {
		return errIGDPolicy
	}
	return nil
}

func igdChannel(ctx context.Context, s *igdRuntime, report *os.File, ready chan struct{}) error {
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "igd-lease", "--worker")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Env = []string{"LC_ALL=C"}
	input, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	defer output.Close()
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	enc := json.NewEncoder(input)
	if err := enc.Encode(slices.Sorted(maps.Keys(s.registry.owners))); err != nil {
		return err
	}
	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 1024), 1024)
	if !scanner.Scan() || scanner.Text() != `"ready"` {
		return errIGDScope
	}
	if ready != nil {
		close(ready)
	}
	for scanner.Scan() {
		var q igdRequest
		if ctx.Err() != nil {
			break
		}
		if json.Unmarshal(scanner.Bytes(), &q) != nil {
			return errIGDPolicy
		}
		code := s.apply(q, report)
		if enc.Encode(code) != nil {
			return errIGDPolicy
		}
	}
	if ctx.Err() == nil {
		return errIGDScope
	}
	return nil
}

// IGDLease is an explicit, short-lived, isolated test service. Never attach
// to the host firewall or adopt a table left by another process.
func IGDLease(args []string, in io.Reader, out io.Writer) (result error) {
	if !igdIsolated() {
		return errIGDScope
	}
	if slices.Equal(args, []string{"--cleanup"}) {
		return igdReaper(in, out)
	}
	if slices.Equal(args, []string{"--worker"}) {
		return igdWorker(in, out)
	}
	panel := slices.Equal(args, []string{"--panel"})
	var report *os.File
	if slices.Equal(args, []string{"--report"}) {
		pipe, ok := out.(*os.File)
		if !ok {
			return errIGDPolicy
		}
		st, err := pipe.Stat()
		if err != nil || st.Mode()&os.ModeNamedPipe == 0 {
			return errIGDPolicy
		}
		report = pipe
	} else if !panel && len(args) != 0 {
		return errIGDPolicy
	}
	data, err := io.ReadAll(io.LimitReader(in, FirewallRulesWireLimit+1))
	if err != nil || len(data) > FirewallRulesWireLimit {
		return errIGDPolicy
	}
	var policy igdPolicy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&policy) != nil || dec.Decode(new(any)) != io.EOF {
		return errIGDPolicy
	}
	base, err := igdStatic()
	if err != nil {
		return errIGDScope
	}
	wan, err := net.InterfaceByName(igdWAN)
	if err != nil {
		return err
	}
	state := &igdRuntime{kernel: igdKernel{static: base, wanIndex: wan.Index, wanMAC: wan.HardwareAddr.String()}, disabled: map[string]bool{}}
	registry, err := newIGDRegistry(policy, igdBinding, igdNextMark, func(grants igdGrants) error {
		err := state.commit(grants)
		if err != nil {
			state.withdraw()
		}
		return err
	})
	if err != nil {
		return err
	}
	if !igdStaticMatches(policy.Forwards) {
		return errIGDPolicy
	}
	stop, unsubscribe := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer unsubscribe()
	ctx, cancel := context.WithTimeout(stop, 11*time.Minute)
	defer cancel()
	state.registry = registry
	state.stop = cancel
	var cleanup func() error
	if err := igdStable(func() error {
		var err error
		state.kernel.handle, cleanup, err = igdWatch()
		return err
	}); err != nil {
		return err
	}
	defer func() {
		if err := cleanup(); err != nil {
			result = err
		}
	}()
	if err := igdStable(state.check); err != nil {
		return err
	}
	path := igdControl
	if panel {
		if len(registry.owners) != 2 {
			return errIGDPolicy
		}
		state.paused = true
		state.panel = &igdPanel{ctx: ctx, generation: rand.Text()}
		path = igdPublished
	}
	l, err := igdSocket(path)
	if err != nil {
		return err
	}
	var jobs sync.WaitGroup
	jobs.Go(func() { state.listen(l) })
	jobs.Go(func() { state.maintain(ctx) })
	defer func() { cancel(); l.Close(); jobs.Wait() }()
	if panel {
		<-ctx.Done()
		state.mu.Lock()
		done := state.panel.done
		state.mu.Unlock()
		if done != nil {
			<-done
		}
		return nil
	}
	return igdChannel(ctx, state, report, nil)
}
