package network

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

// Exact destinations complete the dual-stack policy. No port falls back
// from an assisted destination to an ordinary direct connection.
type pathTargets struct {
	Direct  netip.Addr `json:"direct"`
	Direct6 netip.Addr `json:"direct6"`
	Zapret  netip.Addr `json:"zapret"`
}

type pathRule struct {
	Source      netip.Addr      `json:"source"`
	Destination netip.Addr      `json:"destination"`
	Path        pathpolicy.Path `json:"path"`
}

func (p transparentPolicy) pathRules() []pathRule {
	x, d := p.Paths, p.Dual
	if x == nil || d == nil {
		return nil
	}
	group := pathpolicy.Path{Kind: pathpolicy.Proxy, Group: p.Group}
	direct := pathpolicy.Path{Kind: pathpolicy.Direct}
	deny := pathpolicy.Path{Kind: pathpolicy.Block}
	return []pathRule{
		{p.Client, p.Proxy, group}, {p.Client, p.Block, deny}, {p.Client, x.Direct, direct},
		{p.Client, x.Zapret, pathpolicy.Path{Kind: pathpolicy.Assisted}},
		{d.Client, d.Proxy, group}, {d.Client, d.Block, deny}, {d.Client, x.Direct6, direct},
	}
}

func (p transparentPolicy) validatePaths(prefixes, lan []netip.Prefix) error {
	if p.Paths == nil {
		return nil
	}
	bad := errors.New("invalid_path_targets")
	if p.Dual == nil {
		return bad
	}
	seen := map[netip.Addr]bool{}
	for _, r := range p.pathRules() {
		if seen[r.Destination] {
			return bad
		}
		seen[r.Destination] = true
	}
	// Reuse every address, family and locally connected network check.
	q := p
	q.Paths = nil
	q.Recovery = nil
	d := *p.Dual
	q.Dual = &d
	q.Proxy, q.Block, d.Proxy = p.Paths.Direct, p.Paths.Zapret, p.Paths.Direct6
	return q.validate(prefixes, lan)
}

func queueOwner() (string, error) {
	raw, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "62232" {
			return f[1], nil
		}
	}
	return "", nil
}

const pathUnit = "b5-path-zapret.service"
const pathRoot = "/opt/debian-router-b5-2840/current/"

func (p *tunPlan) preparePaths() error {
	x := p.Policy.Paths
	if x == nil {
		return nil
	}
	if owner, err := queueOwner(); err != nil || owner != "" {
		return errors.New("path_queue_busy")
	}
	// A previously failed lease may have left its worker alive.
	if state, err := tunRun(nil, "/usr/bin/systemctl", "show", pathUnit, "-P", "LoadState"); err != nil || strings.TrimSpace(state) != "not-found" {
		return errors.New("path_unit_busy")
	}
	for _, r := range p.Policy.pathRules() {
		family := "-4"
		if r.Source.Is6() {
			family = "-6"
		}
		route, err := tunIP(family, "route", "get", r.Destination.String(), "from", r.Source.String(), "iif", p.lan)
		if err != nil || !strings.Contains(route, " dev "+p.wan+" ") {
			return errors.New("not_wan_destination")
		}
	}
	generated, err := tunIP("-4", "route", "get", x.Zapret.String(), "mark", "0x40000000")
	if err != nil || !strings.Contains(generated, " dev "+p.wan+" ") {
		return errors.New("generated_route_conflict")
	}
	// Keep the scoped worker independent of the global service and its saved exclusions.
	if _, err := os.Lstat("/etc/debian-router-b5-2840/zapret/current"); !os.IsNotExist(err) {
		return errors.New("custom_zapret_profile")
	}
	p.Paths = p.Policy.pathRules()
	if p.Policy.Recovery != nil {
		for i := range p.Paths {
			if p.Paths[i].Path.Kind == pathpolicy.Assisted {
				p.Paths[i].Path.Kind = pathpolicy.Block
			}
		}
		p.Changes = "Coordinated IPv4 TCP/443 and UDP/19302 at " + x.Zapret.String() + " initially blocked, new flows only. Other dual targets unchanged. WAN " + p.wan + ", LAN " + p.lan
		return nil
	}
	p.Changes = "Exact paths on " + p.lan + " -> " + p.wan + ". Hysteria2 via b5tun 24170, explicit direct, block, scoped ALT11 IPv4 TCP/443 and UDP/19302. Drop other forwarded traffic of this client. No global service."
	return nil
}

// Start only the packaged worker in a transient sandbox. It has no nft hook
// until the entire selection transaction has passed nft -c.
func (p tunPlan) startAssistance() error {
	if _, err := tunRun(nil, pathRoot+"zapret-alt11.sh", pathRoot+"zapret-assets", "--dry-run"); err != nil {
		return err
	}
	args := []string{"--quiet", "--collect", "--unit=" + pathUnit}
	for _, property := range []string{"Type=exec", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes", "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6 AF_PACKET", "UMask=0077", fmt.Sprintf("RuntimeMaxSec=%ds", p.Policy.Seconds+90)} {
		args = append(args, "-p", property)
	}
	args = append(args, "--", pathRoot+"zapret-alt11.sh", pathRoot+"zapret-assets")
	if _, err := tunRun(nil, "/usr/bin/systemd-run", args...); err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		if owner, err := queueOwner(); err == nil && owner != "" {
			if ownsQueue(owner) {
				return nil
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.Join(errors.New("path_queue_not_ready"), stopAssistance())
}

// Require the packaged single-socket nfqws. Fail closed if netlink assigns
// any port ID other than the main process PID.
func ownsQueue(owner string) bool {
	pid, err := tunRun(nil, "/usr/bin/systemctl", "show", pathUnit, "-P", "MainPID")
	if err != nil || owner == "" || owner == "0" || strings.TrimSpace(pid) != owner {
		return false
	}
	exe, err := os.Stat("/proc/" + owner + "/exe")
	expected, e := os.Stat(pathRoot + "zapret-assets/bin/nfqws")
	return err == nil && e == nil && os.SameFile(exe, expected)
}

func stopAssistance() error {
	state, err := tunRun(nil, "/usr/bin/systemctl", "show", pathUnit, "-P", "LoadState")
	if err != nil || strings.TrimSpace(state) != "not-found" {
		if _, err = tunRun(nil, "/usr/bin/systemctl", "stop", pathUnit); err != nil {
			return errors.New("path_worker_stop_failed")
		}
	}
	owner, e := queueOwner()
	state, err = tunRun(nil, "/usr/bin/systemctl", "show", pathUnit, "-P", "ActiveState")
	if e != nil || owner != "" || err != nil || strings.TrimSpace(state) != "inactive" {
		return errors.New("path_worker_cleanup_unconfirmed")
	}
	return nil
}

func (p tunPlan) pathGuards(b *strings.Builder) {
	d := p.Policy.Dual
	if p.Policy.Recovery != nil {
		p.recoveryRules(b)
	}
	// Guard is after routing, before edge. Return still requires the regular
	// WAN firewall. Input to the router never reaches this chain.
	for _, r := range p.Paths {
		if r.Path.Kind != pathpolicy.Direct && r.Path.Kind != pathpolicy.Assisted {
			continue
		}
		family := "ip"
		if r.Source.Is6() {
			family = "ip6"
		}
		match := fmt.Sprintf(`iifname "%s" ether saddr %s %s saddr %s %s daddr %s oifname "%s" ct direction original meta mark & 0x5f000000 == 0`, p.lan, d.MAC, family, r.Source, family, r.Destination, p.wan)
		if r.Path.Kind == pathpolicy.Direct {
			fmt.Fprintf(b, "add rule inet %s guard %s meta l4proto { tcp, udp } counter return\n", tunOwner, match)
			continue
		}
		if p.Policy.Recovery != nil {
			continue
		}
		for _, port := range []string{"tcp dport 443", "udp dport 19302"} {
			fmt.Fprintf(b, "add rule inet %s guard %s %s counter meta mark set meta mark | 0x02000000 return\n", tunOwner, match, port)
		}
	}
	fmt.Fprintf(b, `add chain inet %[1]s generated { type filter hook output priority raw; policy accept; }
add rule inet %[1]s generated meta mark & 0x40000000 != 0 oifname != "%[2]s" counter drop
add rule inet %[1]s generated meta mark & 0x40000000 != 0 ip daddr != %[3]s counter drop
add rule inet %[1]s generated meta mark & 0x40000000 != 0 counter notrack
add chain inet %[1]s assisted { type filter hook postrouting priority srcnat + 1; policy accept; }
add rule inet %[1]s assisted oifname "%[2]s" ip daddr %[3]s meta mark & 0x02000000 != 0 meta mark set meta mark & 0xfdffffff counter queue num 62232
`, tunOwner, p.wan, p.Policy.Paths.Zapret)
}
