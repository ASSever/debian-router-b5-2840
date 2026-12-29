package network

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const tunTable = "24170"
const tunBit = "0x10000000"
const tunDevice = "b5tun"
const tunOwner = "b5_transparent"
const nftPath = "/usr/sbin/nft"

type dualTargets struct {
	Client netip.Addr `json:"client"`
	Proxy  netip.Addr `json:"proxy"`
	Block  netip.Addr `json:"block"`
	MAC    string     `json:"mac"`
}

type transparentPolicy struct {
	Recovery *pathpolicy.Recovery `json:"recovery,omitempty"`
	Paths    *pathTargets         `json:"paths,omitempty"`
	Dual     *dualTargets         `json:"dual,omitempty"`
	Client   netip.Addr           `json:"client"`
	Proxy    netip.Addr           `json:"proxy"`
	Block    netip.Addr           `json:"block"`
	Group    string               `json:"group"`
	Seconds  int                  `json:"seconds"`
}

type tunPlan struct {
	Paths       []pathRule `json:"paths,omitempty"`
	wan         string
	Policy      transparentPolicy `json:"policy"`
	Revision    string            `json:"revision"`
	Generation  string            `json:"generation"`
	Changes     string            `json:"changes"`
	config      []byte
	lan         string
	position    string
	managed     *managedGrant
	startupLock *os.File
}

func (p transparentPolicy) validate(prefixes []netip.Prefix, lan []netip.Prefix) error {
	bad := errors.New("invalid_transparent_policy")
	if p.Recovery != nil && (p.Paths == nil || p.Recovery.Validate() != nil) {
		return bad
	}
	if p.Seconds < 10 || p.Seconds > 900 || !regexp.MustCompile("^[a-z][a-z0-9-]{0,23}$").MatchString(p.Group) || p.Proxy == p.Block {
		return bad
	}
	if d := p.Dual; d != nil {
		mac, err := net.ParseMAC(d.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() != d.MAC || d.MAC == "00:00:00:00:00:00" || d.Proxy == d.Block {
			return bad
		}
		for _, addr := range []netip.Addr{d.Client, d.Proxy, d.Block} {
			if !addr.Is6() || addr.Zone() != "" || !netip.MustParsePrefix("2000::/3").Contains(addr) {
				return bad
			}
		}
		connected := false
		for _, prefix := range lan {
			if prefix.Contains(d.Client) && prefix.Masked().Addr() != d.Client {
				connected = true
			}
		}
		if !connected {
			return bad
		}
		for _, prefix := range prefixes {
			if prefix.Addr() == d.Client || prefix.Contains(d.Proxy) || prefix.Contains(d.Block) || prefix.Overlaps(netip.MustParsePrefix("fd00:100::/126")) {
				return bad
			}
		}
	}
	local := false
	for _, network := range lan {
		if network.Contains(p.Client) && p.Client != network.Masked().Addr() && network.Contains(p.Client.Next()) {
			local = true
		}
	}
	if !local || !p.Client.Is4() || !p.Client.IsGlobalUnicast() {
		return bad
	}
	for _, addr := range []netip.Addr{p.Proxy, p.Block} {
		if !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.As4()[0] == 0 || addr.As4()[0] >= 224 || netip.MustParsePrefix("100.64.0.0/10").Contains(addr) {
			return bad
		}
	}
	for _, prefix := range prefixes {
		if prefix.Addr() == p.Client || prefix.Contains(p.Proxy) || prefix.Contains(p.Block) {
			return bad
		}
	}
	return p.validatePaths(prefixes, lan)
}

// Run only fixed programs. No command, option or nft expression comes from stdin.
func tunRun(data []byte, program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.Output()
	if err != nil {
		if program == ipBinary && len(args) >= 3 {
			return "", fmt.Errorf("transparent_ip_failed: %s %s %s", args[0], args[1], args[2])
		}
		return "", fmt.Errorf("transparent_command_failed: %s %s", filepath.Base(program), args[0])
	}
	return string(out), nil
}

func tunIP(args ...string) (string, error) { return tunRun(nil, ipBinary, args...) }

func (p *tunPlan) loadOutbound() error {
	root := proxy.ProfileStatePath
	gen, err := os.Readlink(filepath.Join(root, "active"))
	if err != nil || !regexp.MustCompile("^generation-[0-9]+$").MatchString(gen) {
		return errors.New("profile_unavailable")
	}
	p.Generation = gen
	raw, err := os.ReadFile(filepath.Join(root, gen, "config.json"))
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err != nil || json.Unmarshal(raw, &cfg) != nil {
		return errors.New("profile_unavailable")
	}
	var target string
	for _, o := range cfg.Outbounds {
		if o["type"] == "selector" && o["tag"] == "group-"+p.Policy.Group {
			target, _ = o["default"].(string)
		}
	}
	for _, o := range cfg.Outbounds {
		if target == "" || o["tag"] != target || (o["type"] != "vless" && o["type"] != "hysteria2") {
			continue
		}
		addresses := []string{"172.30.255.1/30"}
		if p.Policy.Dual != nil {
			if o["type"] != "hysteria2" || o["network"] == "tcp" || o["network"] == "udp" {
				return errors.New("unsupported_dual_outbound")
			}
			addresses = append(addresses, "fd00:100::1/126")
		}
		p.config, err = json.Marshal(map[string]any{
			"log":       map[string]bool{"disabled": true},
			"dns":       map[string]any{"servers": []map[string]string{{"type": "local", "tag": "local-dns"}}},
			"inbounds":  []map[string]any{{"type": "tun", "interface_name": tunDevice, "address": addresses, "udp_timeout": "30s", "stack": "gvisor", "mtu": 1400, "auto_route": false, "iproute2_table_index": 24170, "auto_redirect": false, "dns_mode": "disabled"}},
			"outbounds": []map[string]any{o},
			"route":     map[string]string{"final": target, "default_domain_resolver": "local-dns"},
		})
		return err
	}
	return errors.New("unsupported_proxy_group")
}

// The standard WAN guard only matches the conntrack status, it does not translate.
func hasDNAT(rules string) bool {
	return strings.Contains(strings.ReplaceAll(rules, "ct status dnat counter drop", ""), " dnat ")
}
func prepareTun(policy transparentPolicy, assignment roles.Resolver) (tunPlan, error) {
	p := tunPlan{Policy: policy, lan: assignment.LAN, wan: assignment.WAN}
	conflict := errors.New("transparent_conflict")
	if !roles.ValidInterfaceName(p.lan) || p.lan == assignment.Management || p.lan == assignment.WAN {
		return p, conflict
	}
	var all, lan []netip.Prefix
	interfaces, err := net.Interfaces()
	if err != nil {
		return p, conflict
	}
	for _, dev := range interfaces {
		if dev.Name == tunDevice {
			return p, conflict
		}
		ips, err := dev.Addrs()
		if err != nil {
			return p, conflict
		}
		for _, ip := range ips {
			prefix, err := netip.ParsePrefix(ip.String())
			if err != nil || prefix.Overlaps(netip.MustParsePrefix("172.30.255.0/30")) {
				return p, conflict
			}
			all = append(all, prefix)
			if dev.Name == p.lan {
				lan = append(lan, prefix)
			}
		}
	}
	if err := policy.validate(all, lan); err != nil {
		return p, err
	}
	if err := p.loadOutbound(); err != nil {
		return p, err
	}
	rules, err := tunRun(nil, nftPath, "-s", "list", "ruleset")
	if err != nil || conflictingMarks(rules) || strings.Contains(rules, "mark ") || strings.Contains(rules, "table inet b5_vpn_") || strings.Contains(rules, "table ip b5_failover") || strings.Contains(rules, "table inet b5_zapret") || strings.Contains(rules, tunOwner) || strings.Contains(rules, "flowtable ") || strings.Contains(rules, "jump device_internet") || strings.Contains(rules, "jump zone_policy") || hasDNAT(rules) {
		return p, conflict
	}
	edge, err := tunRun(nil, nftPath, "-as", "list", "chain", "inet", firewallTable, "forward")
	match := regexp.MustCompile(`(?m)^\s*iifname "` + regexp.QuoteMeta(p.lan) + `" counter drop # handle ([0-9]+)$`).FindStringSubmatch(edge)
	if err != nil || match == nil {
		return p, errors.New("standard_edge_required")
	}
	p.position = match[1]
	iprules, err := tunIP("-4", "rule", "show")
	if err != nil || strings.Contains(iprules, "fwmark") || strings.Contains(iprules, tunTable) {
		return p, conflict
	}
	routes, err := tunIP("-4", "route", "show", "table", "all")
	if err != nil || strings.Contains(routes, "table "+tunTable) || strings.Contains(routes, "172.30.255.") {
		return p, conflict
	}
	for _, dst := range []netip.Addr{policy.Proxy, policy.Block} {
		path, err := tunIP("-4", "route", "get", dst.String(), "from", policy.Client.String(), "iif", p.lan)
		if err != nil || !strings.Contains(path, " dev "+assignment.WAN+" ") {
			return p, errors.New("not_wan_destination")
		}
	}
	p.Changes = "TCP IPv4 only. Proxy and block exact targets, other traffic unchanged. Local addresses excluded. Fail closed during lease. Add b5tun, mark " + tunBit + ", rule/table " + tunTable + " and scoped edge rules on " + p.lan
	if d := policy.Dual; d != nil {
		r6, e := tunIP("-6", "rule", "show")
		if e != nil || strings.Contains(r6, "fwmark") || strings.Contains(r6, tunTable) || strings.Contains(r6, "oif "+tunDevice+" ") {
			return p, conflict
		}
		paths, e := tunIP("-6", "route", "show", "table", "all")
		if e != nil || strings.Contains(paths, "table "+tunTable) || strings.Contains(paths, "fd00:100:") {
			return p, conflict
		}
		iprules += r6
		routes += paths
		for _, dst := range []netip.Addr{d.Proxy, d.Block} {
			path, e := tunIP("-6", "route", "get", dst.String(), "from", d.Client.String(), "iif", p.lan)
			if e != nil || !strings.Contains(path, " dev "+assignment.WAN+" ") {
				return p, errors.New("not_wan_destination")
			}
		}
		p.Changes = "TCP/UDP IPv4+IPv6 via Hysteria2 for exact targets. Drop other forwarded UDP and IPv6 for selected client. Other IPv4 TCP follows normal rules. Fail closed during lease. Add b5tun, mark " + tunBit + ", rule/table " + tunTable + " for both families and scoped edge rules on " + p.lan
	}
	if err := p.preparePaths(); err != nil {
		return p, err
	}
	body, _ := json.Marshal(p)
	p.Revision = fmt.Sprintf("%x", sha256.Sum256(append(body, []byte(edge+iprules+routes)...)))
	return p, nil
}

func (p tunPlan) nft() string {
	a := p.Policy
	var b strings.Builder
	fmt.Fprintf(&b, `create table inet %s
add chain inet %s select { type filter hook prerouting priority -151; policy accept; }
add chain inet %s guard { type filter hook forward priority -152; policy accept; }
add rule inet %s guard meta mark & %s != 0 oifname != "b5tun" counter drop
`, tunOwner, tunOwner, tunOwner, tunOwner, tunBit)
	if d := a.Dual; d != nil {
		if a.Paths != nil {
			p.pathGuards(&b)
		}
		// Bound bursts before conntrack. Forward guards block unselected aliases,
		// including IPv6 temporary addresses from the same Ethernet client.
		fmt.Fprintf(&b, `add chain inet %[1]s early { type filter hook prerouting priority -301; policy accept; }
add rule inet %[1]s early iifname "%[2]s" ether saddr %[3]s meta l4proto udp fib daddr type != local limit rate over 2000/second burst 256 packets counter drop
add rule inet %[1]s guard iifname "%[2]s" ether saddr %[3]s meta nfproto ipv6 oifname != "b5tun" counter drop
add rule inet %[1]s guard iifname "%[2]s" ether saddr %[3]s meta l4proto udp oifname != "b5tun" counter drop
`, tunOwner, p.lan, d.MAC)
		p.familyRules(&b, "ip", a.Client, a.Proxy, a.Block, "{ tcp, udp }")
		p.familyRules(&b, "ip6", d.Client, d.Proxy, d.Block, "{ tcp, udp }")
		fmt.Fprintf(&b, "add rule inet %s guard oifname \"b5tun\" counter drop\n", tunOwner)
	} else {
		p.familyRules(&b, "ip", a.Client, a.Proxy, a.Block, "tcp")
	}
	return b.String()
}

func (p tunPlan) familyRules(b *strings.Builder, family string, client, dst, block netip.Addr, protocol string) {
	match := fmt.Sprintf(`iifname "%s" %s saddr %s ct direction original fib daddr type != local meta l4proto %s`, p.lan, family, client, protocol)
	fmt.Fprintf(b, "add rule inet %s select %s %s daddr %s counter drop\n", tunOwner, match, family, block)
	if d := p.Policy.Dual; d != nil {
		src := fmt.Sprintf(`iifname "%s" %s saddr %s`, p.lan, family, client)
		fmt.Fprintf(b, "add rule inet %s guard %s ether saddr != %s counter drop\n", tunOwner, src, d.MAC)
		fmt.Fprintf(b, "add rule inet %s guard %s %s daddr %s oifname \"b5tun\" meta mark & %s != 0 counter return\n", tunOwner, match, family, dst, tunBit)
		fmt.Fprintf(b, "add rule inet %s guard %s %s daddr { %s, %s } counter drop\n", tunOwner, src, family, dst, block)
		restricted := "meta l4proto != tcp"
		if family == "ip6" || p.Policy.Paths != nil {
			restricted = ""
		}
		fmt.Fprintf(b, `add rule inet %s guard %s %s oifname != "b5tun" counter drop
`, tunOwner, src, restricted)
		fmt.Fprintf(b, "add rule inet %s select %s %s daddr %s ct state new ct count over 128 counter drop\n", tunOwner, match, family, dst)
	}
	fmt.Fprintf(b, "add rule inet %s select %s %s daddr %s counter meta mark set meta mark | %s\n", tunOwner, match, family, dst, tunBit)
	for _, flow := range []string{
		fmt.Sprintf(`iifname "%s" oifname "b5tun" %s saddr %s %s daddr %s meta mark & %s != 0`, p.lan, family, client, family, dst, tunBit),
		fmt.Sprintf(`iifname "b5tun" oifname "%s" %s saddr %s %s daddr %s ct state established,related`, p.lan, family, dst, family, client),
	} {
		fmt.Fprintf(b, "insert rule inet %s forward position %s %s meta l4proto %s counter accept comment \"%s\"\n", firewallTable, p.position, flow, protocol, tunOwner)
	}
}

func edgeHandles() ([]string, error) { return taggedHandles(tunOwner) }

func taggedHandles(owner string) ([]string, error) {
	s, err := tunRun(nil, nftPath, "-a", "list", "chain", "inet", firewallTable, "forward")
	var handles []string
	for _, m := range regexp.MustCompile(`comment "`+owner+`" # handle ([0-9]+)`).FindAllStringSubmatch(s, -1) {
		handles = append(handles, m[1])
	}
	return handles, err
}

func removeTunRules() error {
	handles, err := edgeHandles()
	if err != nil {
		return err
	}
	var batch strings.Builder
	for _, h := range handles {
		fmt.Fprintf(&batch, "delete rule inet %s forward handle %s\n", firewallTable, h)
	}
	fmt.Fprintf(&batch, "delete table inet %s\n", tunOwner)
	_, err = tunRun([]byte(batch.String()), nftPath, "-f", "-")
	return err
}

// Linux publishes the name before sing-box configures the address and
// brings the link up. Installing a route during that window fails with ENETDOWN.
func tunReady(dual bool) bool {
	dev, err := net.InterfaceByName(tunDevice)
	if err != nil || dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagRunning == 0 {
		return false
	}
	addrs, err := dev.Addrs()
	if err != nil {
		return false
	}
	v4, v6 := false, false
	for _, addr := range addrs {
		switch addr.String() {
		case "172.30.255.1/30":
			v4 = true
		case "fd00:100::1/126":
			v6 = true
		}
	}
	return v4 && (!dual || v6)
}
func (p tunPlan) serve(ctx context.Context) (result error) {
	binary := proxy.InstalledSingBox()
	if _, err := tunRun(p.config, binary, "check", "-c", "/dev/stdin"); err != nil {
		return err
	}
	worker := exec.Command(binary, "run", "-c", "/dev/stdin")
	worker.Stdin = bytes.NewReader(p.config)
	worker.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := worker.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { _ = worker.Wait(); close(done) }()
	defer func() {
		_ = worker.Process.Kill()
		<-done
		// sing-tun installs an IPv6 oif rule even without auto_route. The
		// pin above makes the claim exact, including on abrupt child exit.
		if p.Policy.Dual != nil {
			_, _ = tunIP("-6", "rule", "del", "oif", tunDevice, "lookup", tunTable)
			if rules, err := tunIP("-6", "rule", "show"); err != nil || strings.Contains(rules, "oif "+tunDevice+" ") {
				result = errors.Join(result, errors.New("transparent_oif_cleanup_failed"))
			}
		}
	}()
	for i := 0; ; i++ {
		if tunReady(p.Policy.Dual != nil) {
			break
		}
		if i == 60 {
			return errors.New("tun_unavailable")
		}
		select {
		case <-done:
			return errors.New("tun_unavailable")
		case <-time.After(50 * time.Millisecond):
		}
	}
	// The project enables forwarding per interface. This sysctl disappears with the TUN.
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+tunDevice+"/forwarding", []byte("1\n"), 0); err != nil {
		return err
	}
	families := []string{"-4"}
	if p.Policy.Dual != nil {
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+tunDevice+"/forwarding", []byte("1\n"), 0); err != nil {
			return err
		}
		families = append(families, "-6")
	}
	for _, family := range families {
		for _, args := range [][]string{
			{family, "route", "add", "unreachable", "default", "metric", "32767", "table", tunTable},
			{family, "route", "add", "default", "dev", tunDevice, "metric", "10", "table", tunTable},
			{family, "rule", "add", "pref", tunTable, "fwmark", tunBit + "/" + tunBit, "lookup", tunTable},
		} {
			if p.managed != nil {
				args = append(args, "protocol", managedProtocol)
			}
			if _, err := tunIP(args...); err != nil {
				return err
			}
			defer func() {
				args[2] = "del"
				if _, err := tunIP(args...); err != nil {
					if args[5] == tunDevice {
						if _, gone := net.InterfaceByName(tunDevice); gone != nil {
							return
						}
					}
					result = errors.Join(result, err)
				}
			}()
		}
	}
	if p.Policy.Paths != nil {
		if err := p.startAssistance(); err != nil {
			return err
		}
		defer func() { result = errors.Join(result, stopAssistance()) }()
	}
	batch := []byte(p.nft())
	if p.managed != nil {
		batch = p.managed.tag(batch)
	}
	if _, err := tunRun(batch, nftPath, "-c", "-f", "-"); err != nil {
		return err
	}
	if p.Policy.Paths != nil {
		owner, err := queueOwner()
		if err != nil || !ownsQueue(owner) {
			return errors.New("path_worker_changed")
		}
	}
	if _, err := tunRun(batch, nftPath, "-f", "-"); err != nil {
		return err
	}
	owner := tunOwner
	if p.managed == nil {
		defer func() { result = errors.Join(result, removeTunRules()) }()
	} else {
		owner = p.managed.owner()
		defer func() { result = errors.Join(result, p.managed.withdraw()) }()
	}
	handles, err := taggedHandles(owner)
	count := 2 * len(families)
	if p.Policy.Recovery != nil {
		count += 2
	}
	if err != nil || len(handles) != count {
		return errors.New("transparent_readback_failed")
	}
	path, err := tunIP("-4", "route", "get", p.Policy.Proxy.String(), "from", p.Policy.Client.String(), "iif", p.lan, "mark", tunBit)
	if err != nil || !strings.Contains(path, "dev "+tunDevice) {
		return errors.New("transparent_route_failed")
	}
	if d := p.Policy.Dual; d != nil {
		path, e := tunIP("-6", "route", "get", d.Proxy.String(), "from", d.Client.String(), "iif", p.lan, "mark", tunBit)
		if e != nil || !strings.Contains(path, "dev "+tunDevice) {
			return errors.New("transparent_route_failed")
		}
	}
	signal.Ignore(syscall.SIGPIPE)
	if p.managed != nil {
		if err := syscall.Flock(int(p.startupLock.Fd()), syscall.LOCK_UN); err != nil {
			return err
		}
		return p.managed.monitor(ctx, done)
	}
	if p.Policy.Recovery != nil {
		return p.coordinate(ctx, worker.Process.Pid)
	}
	fmt.Println("active", p.Revision, worker.Process.Pid)
	timer := time.NewTimer(time.Duration(p.Policy.Seconds) * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	case <-done:
		// Keep the guard installed until expiry even if the SSH pipe is gone.
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
	}
	return nil
}

// Transparent is a bounded root-only foreground lease, never started at boot.
func Transparent(ctx context.Context, args []string, input io.Reader, assignment roles.Resolver) error {
	if os.Geteuid() != 0 {
		return errors.New("root_required")
	}
	if len(args) > 0 && args[0] == "service" {
		return managedCLI(ctx, args[1:], input, assignment)
	}
	if len(args) > 0 && (args[0] == "history" || args[0] == "revise" || args[0] == "simulate") {
		return recoveryCLI(args, input)
	}
	preview := len(args) == 1 && args[0] == "preview"
	if !preview && (len(args) != 2 || args[0] != "apply") {
		return errors.New("expected preview or apply REVISION")
	}
	var policy transparentPolicy
	raw, err := io.ReadAll(io.LimitReader(input, 4097))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err != nil || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || len(raw) > 4096 || dec.Decode(&policy) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid_transparent_policy")
	}
	// The independent lease survives loss of the invoking SSH process. A
	// normal signal requests early rollback, otherwise the child owns expiry.
	if !preview && os.Getenv("B5_LEASE_PID") != fmt.Sprint(os.Getppid()) {
		child := exec.Command("/proc/self/exe", append([]string{"transparent"}, args...)...)
		child.Env = append(os.Environ(), fmt.Sprintf("B5_LEASE_PID=%d", os.Getpid()))
		child.Stdin = bytes.NewReader(raw)
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := child.Start(); err != nil {
			return err
		}
		done := make(chan error, 1)
		go func() { done <- child.Wait() }()
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			_ = child.Process.Signal(syscall.SIGTERM)
			return <-done
		}
	}
	if !preview {
		for _, spec := range []struct {
			name string
			mode int
		}{
			{"/run/lock/debian-router-install.lock", syscall.LOCK_SH},
			{"/opt/debian-router-b5-2840", syscall.LOCK_EX},
		} {
			f, err := os.Open(spec.name)
			if err != nil {
				return err
			}
			defer f.Close()
			if syscall.Flock(int(f.Fd()), spec.mode|syscall.LOCK_NB) != nil {
				return errors.New("path_owner_busy")
			}
		}
		lock, err := os.OpenFile("/run/b5-transparent.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			return errors.New("transparent_busy")
		}
	}
	if _, err := os.Lstat(managedPath); !os.IsNotExist(err) {
		return errors.New("managed_proxy_reserved")
	}
	plan, err := prepareTun(policy, assignment)
	if err != nil {
		return err
	}
	if preview {
		return json.NewEncoder(os.Stdout).Encode(plan)
	}
	if args[1] != plan.Revision {
		return errors.New("transparent_changed")
	}
	return plan.serve(ctx)
}
