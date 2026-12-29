package privilegedagent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const zapPathUnit = `[Unit]
Description=Selected Zapret path in dedicated forwarding namespace
After=network-online.target debian-router-agent.service
ConditionPathExists=/var/lib/debian-router-agent/zapret-path.json

[Service]
Type=notify
NetworkNamespacePath=/run/netns/b5-zapret-path
OpenFile=/proc/1/ns/net:initial-netns:read-only
ExecStart=/opt/debian-router-b5-2840/current/router-agent zapret-path run
TimeoutStartSec=30s
TimeoutStopSec=10s
KillMode=mixed
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ReadWritePaths=/run
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6 AF_PACKET
TasksMax=48
MemoryMax=128M
LimitCORE=0
UMask=0077

[Install]
WantedBy=multi-user.target
`

const zapNft = "/usr/sbin/nft"
const zapIP = "/usr/sbin/ip"

func zapQueue() string {
	data, e := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	if e != nil && !os.IsNotExist(e) {
		return "unknown"
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) > 1 && f[0] == "62232" {
			return f[1]
		}
	}
	return ""
}

func (b zapBinding) allowed(a roles.Resolver, running bool) bool {
	if !running && zapQueue() != "" {
		return false
	}
	if a.LAN == a.WAN || a.LAN == a.Management || a.WAN == a.Management || !roles.ValidInterfaceName(a.LAN) || !roles.ValidInterfaceName(a.WAN) {
		return false
	}
	data, e := zapRead(zapIP, "-j", "-d", "link", "show")
	var links []struct {
		Name    string `json:"ifname"`
		Address string
		State   string `json:"operstate"`
		Space   *int   `json:"link_netnsid"`
		Info    struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if e != nil || json.Unmarshal([]byte(data), &links) != nil || len(links) != 3 {
		return false
	}
	spaces := map[int]bool{}
	for _, l := range links {
		if l.Name == "lo" {
			continue
		}
		if l.Name != a.LAN && l.Name != a.WAN || l.State != "UP" || l.Info.Kind != "veth" || l.Space == nil || spaces[*l.Space] {
			return false
		}
		spaces[*l.Space] = true
	}
	if len(spaces) != 2 {
		return false
	}
	tables, e := zapRead(zapNft, "list", "tables")
	if e != nil {
		return false
	}
	for _, line := range strings.Split(tables, "\n") {
		if line != "table inet debian_router_edge" && (!running || line != "table inet b5_zap_path") {
			return false
		}
	}
	edge, e := zapRead(zapNft, "-s", "list", "table", "inet", "debian_router_edge")
	if e != nil || !strings.Contains(edge, "hook forward") || !strings.Contains(edge, "policy drop") ||
		strings.Contains(edge, "mark ") || strings.Contains(edge, "queue") || strings.Contains(edge, "flowtable") || strings.Contains(edge, " dnat ") {
		return false
	}
	for _, af := range []string{"-4", "-6"} {
		rules, e := zapRead(zapIP, af, "rule", "show")
		if e != nil {
			return false
		}
		for _, line := range strings.Split(rules, "\n") {
			switch strings.Join(strings.Fields(line), " ") {
			case "0: from all lookup local", "32766: from all lookup main", "32767: from all lookup default":
			default:
				return false
			}
		}
	}
	for _, args := range [][]string{{b.Rule.Source}, {b.Rule.Destination, "from", b.Rule.Source, "iif", a.LAN}, {b.Rule.Destination, "mark", "0x40000000"}} {
		dev := a.WAN
		if len(args) == 1 {
			dev = a.LAN
		}
		result, e := zapRead(zapIP, append([]string{"-4", "-j", "route", "get"}, args...)...)
		var rows []struct{ Dev, Type string }
		if e != nil || json.Unmarshal([]byte(result), &rows) != nil || len(rows) != 1 || rows[0].Dev != dev || rows[0].Type != "" && rows[0].Type != "unicast" {
			return false
		}
	}
	return true
}

func (b zapBinding) worker(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, zapScript, append([]string{zapAssets}, args...)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "ZAPRET_CONFIG_DIR=" + zapRoot + "/" + b.Generation}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd
}
func (b zapBinding) dry(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	return b.worker(ctx, "--dry-run").Run()
}
func (b zapBinding) owner() string { return "grant_" + b.Revision }

func zapBatch(data string, check bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	opts := []string{"-f", "-"}
	if check {
		opts = append([]string{"-c"}, opts...)
	}
	cmd := exec.CommandContext(ctx, zapNft, opts...)
	cmd.Stdin = strings.NewReader(data)
	if cmd.Run() != nil {
		return errZapPath
	}
	return nil
}

// No bypass. A missing owner or an expired permit denies just the scoped
// destination. Never enqueue traffic from local services or another client.
func (b zapBinding) rules(a roles.Resolver, pid int) string {
	r := b.Rule
	var out strings.Builder
	fmt.Fprintf(&out, `create table inet b5_zap_path
add chain inet b5_zap_path %s
add chain inet b5_zap_path worker_%d_%d
add set inet b5_zap_path live { type ipv4_addr; flags timeout; size 1; }
add chain inet b5_zap_path select_path { type filter hook forward priority 10; policy accept; }
add chain inet b5_zap_path generated { type filter hook output priority raw; policy accept; }
add chain inet b5_zap_path submit { type filter hook postrouting priority srcnat + 1; policy accept; }
`, b.owner(), os.Getpid(), pid)
	ports := []string{"tcp dport 443"}
	if b.Profile == "alt11" {
		ports = append(ports, "udp dport 19302")
	}
	for _, port := range ports {
		fmt.Fprintf(&out, `add rule inet b5_zap_path select_path iifname %q oifname %q ether saddr %s ip saddr %s ip daddr %s ip daddr @live ct direction original meta mark 0 %s counter meta mark set 0x02000000 return comment %q
`, a.LAN, a.WAN, r.MAC, r.Source, r.Destination, port, r.ID)
	}
	for _, key := range []string{"ip saddr " + r.Source, "ether saddr " + r.MAC} {
		fmt.Fprintf(&out, `add rule inet b5_zap_path select_path iifname %q %s ip daddr %s counter drop
`, a.LAN, key, r.Destination)
	}
	fmt.Fprintf(&out, `add rule inet b5_zap_path generated meta mark & 0x40000000 != 0 oifname != "%[1]s" counter drop
add rule inet b5_zap_path generated meta mark & 0x40000000 != 0 ip daddr != %[2]s counter drop
add rule inet b5_zap_path generated meta mark & 0x40000000 != 0 counter notrack
add rule inet b5_zap_path submit iifname "%[3]s" oifname "%[1]s" ct direction original ct original ip saddr %[4]s ip daddr %[2]s meta mark 0x02000000 meta mark set 0 counter queue num 62232
`, a.WAN, r.Destination, a.LAN, r.Source)
	return out.String()
}

func (b zapBinding) permit(live bool) error {
	batch := "flush chain inet b5_zap_path " + b.owner() + "\nflush set inet b5_zap_path live\n"
	if live {
		batch += "add element inet b5_zap_path live { " + b.Rule.Destination + " timeout 5s }\n"
	}
	return zapBatch(batch, false)
}

// Bind the effective rules to their read-back. Ignore counters, the
// expiring address and our own empty seal, but no other change.
var zapSeal = regexp.MustCompile("^chain seal_([a-f0-9]{64}) \\{$")

func (b zapBinding) layout(seal bool) bool {
	raw, e := zapRead(zapNft, "-s", "-n", "list", "table", "inet", "b5_zap_path")
	if e != nil || !strings.Contains(raw, "chain "+b.owner()+" {") {
		return false
	}
	hash := sha256.New()
	var present string
	lines := strings.Split(raw, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || line == "elements = { "+b.Rule.Destination+" timeout 5s }" {
			continue
		}
		if match := zapSeal.FindStringSubmatch(line); len(match) == 2 {
			if present != "" || i+1 >= len(lines) || strings.TrimSpace(lines[i+1]) != "}" {
				return false
			}
			i++
			present = match[1]
			continue
		}
		fmt.Fprintln(hash, line)
	}
	expected := fmt.Sprintf("%x", hash.Sum(nil))
	if seal {
		return present == "" && zapBatch("add chain inet b5_zap_path seal_"+expected+"\n", false) == nil
	}
	return present == expected
}

func (b zapBinding) detach() error {
	tables, e := zapRead(zapNft, "list", "tables")
	if e != nil {
		return errZapPath
	}
	if !strings.Contains(tables, "table inet b5_zap_path\n") && !strings.HasSuffix(tables, "table inet b5_zap_path") {
		return nil
	}
	if !b.layout(false) {
		return errZapPath
	}
	if zapQueue() != "" {
		return errZapPath
	}
	return zapBatch("delete chain inet b5_zap_path "+b.owner()+"\ndelete table inet b5_zap_path\n", false)
}

func zapOwns(parent, child string) bool {
	if child == "" || child == "0" || child == "unknown" || zapQueue() != child {
		return false
	}
	data, e := os.ReadFile("/proc/" + child + "/status")
	if e != nil || !strings.Contains(string(data), "\nPPid:\t"+parent+"\n") {
		return false
	}
	for _, state := range []string{"T", "t", "Z", "X"} {
		if strings.Contains(string(data), "\nState:\t"+state) {
			return false
		}
	}
	cmd, e := os.ReadFile("/proc/" + child + "/cmdline")
	return e == nil && strings.HasPrefix(string(cmd), nfqBinary+"\x00")
}

var zapWorkerID = regexp.MustCompile(`chain worker_([0-9]+)_([0-9]+) \{`)
var zapQueued = regexp.MustCompile(`counter packets ([0-9]+) bytes [0-9]+ queue (?:num |to )?62232`)

func (b zapBinding) status(a roles.Resolver) error {
	actual, e := b.pin(a)
	current := e == nil && actual == b
	data, e := zapRead(zapNft, "-n", "list", "table", "inet", "b5_zap_path")
	owned, live := false, false
	var count uint64
	if e == nil && b.layout(false) {
		worker := zapWorkerID.FindStringSubmatch(data)
		if len(worker) == 3 {
			owned = zapOwns(worker[1], worker[2])
		}
		q := zapQueued.FindStringSubmatch(data)
		if len(q) == 2 {
			count, _ = strconv.ParseUint(q[1], 10, 64)
			live = strings.Contains(data, "elements = { "+b.Rule.Destination+" timeout") && b.allowed(a, true)
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"confirmed": true, "revision": b.Revision, "profile": b.Profile, "rule": b.Rule.ID, "current": current,
		"owned": owned, "ready": current && owned && live, "packets": count, "delivery": "unknown"})
}

func (b zapBinding) run(ctx context.Context, a roles.Resolver, lock *os.File) error {
	fresh, e := b.pin(a)
	if e != nil || fresh != b || !b.allowed(a, false) || b.dry(ctx) != nil {
		return errZapPath
	}
	cmd := b.worker(context.Background())
	if cmd.Start() != nil {
		return errZapPath
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() {
		_ = cmd.Process.Kill()
		<-done
	}()
	parent, child := strconv.Itoa(os.Getpid()), strconv.Itoa(cmd.Process.Pid)
	for i := 0; i < 60 && !zapOwns(parent, child); i++ {
		select {
		case <-done:
			return errZapPath
		case <-ctx.Done():
			return nil
		case <-time.After(50 * time.Millisecond):
		}
	}
	rules := b.rules(a, cmd.Process.Pid)
	fresh, e = b.pin(a)
	if e != nil || fresh != b || !zapOwns(parent, child) || zapBatch(rules, true) != nil || zapBatch(rules, false) != nil || !b.layout(true) {
		return errZapPath
	}
	if lock.Close() != nil {
		return errZapPath
	}
	started := false
	for {
		fresh, e = b.pin(a)
		if e != nil || fresh != b || !zapOwns(parent, child) || !b.allowed(a, true) || !b.layout(false) || b.permit(true) != nil {
			break
		}
		if !started {
			if path := os.Getenv("NOTIFY_SOCKET"); path != "" {
				socket, e := net.Dial("unixgram", path)
				if e != nil {
					return errZapPath
				}
				_, e = socket.Write([]byte("READY=1"))
				socket.Close()
				if e != nil {
					return errZapPath
				}
			}
			started = true
		}
		select {
		case <-ctx.Done():
			break
		case <-done:
			break
		case <-time.After(time.Second):
			continue
		}
		break
	}
	// Owner loss closes the permit. Keep the drop rules until a deliberate
	// stop. Never let the failure cleanup remove the guard.
	if !b.layout(false) {
		return errZapPath
	}
	if e := b.permit(false); e != nil {
		return e
	}
	_ = cmd.Process.Kill()
	<-done
	if ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "zapret_path_unavailable")
		<-ctx.Done()
	}
	return b.detach()
}
