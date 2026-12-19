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

	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const tunTable = "24170"
const tunBit = "0x10000000"
const tunDevice = "b5tun"
const tunOwner = "b5_transparent"
const nftPath = "/usr/sbin/nft"

type transparentPolicy struct {
	Client  netip.Addr `json:"client"`
	Proxy   netip.Addr `json:"proxy"`
	Block   netip.Addr `json:"block"`
	Group   string     `json:"group"`
	Seconds int        `json:"seconds"`
}

type tunPlan struct {
	Policy     transparentPolicy `json:"policy"`
	Revision   string            `json:"revision"`
	Generation string            `json:"generation"`
	Changes    string            `json:"changes"`
	config     []byte
	lan        string
	position   string
}

func (p transparentPolicy) validate(prefixes []netip.Prefix, lan []netip.Prefix) error {
	bad := errors.New("invalid_transparent_policy")
	if p.Seconds < 10 || p.Seconds > 900 || !regexp.MustCompile("^[a-z][a-z0-9-]{0,23}$").MatchString(p.Group) || p.Proxy == p.Block {
		return bad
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
	return nil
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
		p.config, err = json.Marshal(map[string]any{
			"log":       map[string]bool{"disabled": true},
			"dns":       map[string]any{"servers": []map[string]string{{"type": "local", "tag": "local-dns"}}},
			"inbounds":  []map[string]any{{"type": "tun", "interface_name": tunDevice, "address": []string{"172.30.255.1/30"}, "stack": "gvisor", "mtu": 1400, "auto_route": false, "auto_redirect": false, "dns_mode": "disabled"}},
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
	p := tunPlan{Policy: policy, lan: assignment.LAN}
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
	if err != nil || conflictingMarks(rules) || strings.Contains(rules, "mark ") || strings.Contains(rules, tunOwner) || strings.Contains(rules, "flowtable ") || strings.Contains(rules, "jump device_internet") || strings.Contains(rules, "jump zone_policy") || hasDNAT(rules) {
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
	match := fmt.Sprintf(`iifname "%s" ip saddr %s ct direction original fib daddr type != local meta l4proto tcp`, p.lan, a.Client)
	fmt.Fprintf(&b, "add rule inet %s select %s ip daddr %s counter drop\n", tunOwner, match, a.Block)
	fmt.Fprintf(&b, "add rule inet %s select %s ip daddr %s counter meta mark set meta mark | %s\n", tunOwner, match, a.Proxy, tunBit)
	for _, flow := range []string{
		fmt.Sprintf(`iifname "%s" oifname "b5tun" ip saddr %s ip daddr %s meta mark & %s != 0`, p.lan, a.Client, a.Proxy, tunBit),
		fmt.Sprintf(`iifname "b5tun" oifname "%s" ip saddr %s ip daddr %s ct state established,related`, p.lan, a.Proxy, a.Client),
	} {
		fmt.Fprintf(&b, "insert rule inet %s forward position %s %s meta l4proto tcp counter accept comment \"%s\"\n", firewallTable, p.position, flow, tunOwner)
	}
	return b.String()
}

func edgeHandles() ([]string, error) {
	s, err := tunRun(nil, nftPath, "-a", "list", "chain", "inet", firewallTable, "forward")
	var handles []string
	for _, m := range regexp.MustCompile(`comment "`+tunOwner+`" # handle ([0-9]+)`).FindAllStringSubmatch(s, -1) {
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
func tunReady() bool {
	dev, err := net.InterfaceByName(tunDevice)
	if err != nil || dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagRunning == 0 {
		return false
	}
	addrs, err := dev.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if addr.String() == "172.30.255.1/30" {
			return true
		}
	}
	return false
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
	defer func() { _ = worker.Process.Kill(); <-done }()
	for i := 0; ; i++ {
		if tunReady() {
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
	for _, args := range [][]string{
		{"-4", "route", "add", "unreachable", "default", "metric", "32767", "table", tunTable},
		{"-4", "route", "add", "default", "dev", tunDevice, "metric", "10", "table", tunTable},
		{"-4", "rule", "add", "pref", tunTable, "fwmark", tunBit + "/" + tunBit, "lookup", tunTable},
	} {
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
	batch := []byte(p.nft())
	if _, err := tunRun(batch, nftPath, "-c", "-f", "-"); err != nil {
		return err
	}
	if _, err := tunRun(batch, nftPath, "-f", "-"); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, removeTunRules()) }()
	handles, err := edgeHandles()
	if err != nil || len(handles) != 2 {
		return errors.New("transparent_readback_failed")
	}
	path, err := tunIP("-4", "route", "get", p.Policy.Proxy.String(), "from", p.Policy.Client.String(), "iif", p.lan, "mark", tunBit)
	if err != nil || !strings.Contains(path, "dev "+tunDevice) {
		return errors.New("transparent_route_failed")
	}
	signal.Ignore(syscall.SIGPIPE)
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
		lock, err := os.OpenFile("/run/b5-transparent.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			return errors.New("transparent_busy")
		}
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
