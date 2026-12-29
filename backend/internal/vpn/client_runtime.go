package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type family struct{ flag, proto, source, inside string }

func (c clientState) families() []family {
	p := c.Profile
	out := []family{{"-4", "ip", p.Selected.IPv4.String(), p.Tunnel4.String()}}
	if p.Tunnel6.IsValid() {
		out = append(out, family{"-6", "ip6", p.Selected.IPv6.String(), p.Tunnel6.String()})
	}
	return out
}
func (f family) rule(lan string) []string {
	return []string{"pref", clientID, "from", f.source, "iif", lan, "lookup", clientID}
}
func (c clientState) rules(a roles.Resolver, resolver netip.Addr) string {
	var b strings.Builder
	fmt.Fprintf(&b, `create table inet %[1]s
add chain inet %[1]s owner_%[2]s
add chain inet %[1]s input { type filter hook input priority -12; policy accept; }
add chain inet %[1]s output { type filter hook output priority -12; policy accept; }
add chain inet %[1]s transit { type filter hook forward priority -12; policy accept; }
add chain inet %[1]s tunnel_nat { type nat hook postrouting priority srcnat - 1; policy accept; }
add rule inet %[1]s input iifname "%[3]s" ip daddr %[4]s meta l4proto { tcp, udp } th sport 53 ct state established counter return
add rule inet %[1]s input iifname "%[3]s" counter drop
add rule inet %[1]s output ip saddr %[4]s oifname != "%[3]s" counter drop
add rule inet %[1]s input iifname "%[5]s" ether saddr %[6]s meta l4proto { tcp, udp } th dport { 53, 853 } counter drop
`, clientTable, c.Revision, clientName, c.Profile.Tunnel4, a.LAN, c.Profile.Selected.MAC)
	c.dnsRules(&b, a.LAN, resolver)
	if !c.Profile.Tunnel6.IsValid() && c.Profile.Selected.IPv6.IsValid() {
		fmt.Fprintf(&b, "add rule inet %s transit iifname %q ip6 saddr %s counter drop\n", clientTable, a.LAN, c.Profile.Selected.IPv6)
		fmt.Fprintf(&b, "add rule inet %s input iifname %q ip6 saddr %s meta l4proto { tcp, udp } th dport { 53, 853 } counter drop\n", clientTable, a.LAN, c.Profile.Selected.IPv6)
	}
	for _, f := range c.families() {
		src := fmt.Sprintf(`iifname "%s" %s saddr %s`, a.LAN, f.proto, f.source)
		fmt.Fprintf(&b, "add rule inet %s input %s meta l4proto { tcp, udp } th dport { 53, 853 } counter drop\n", clientTable, src)
		allow := fmt.Sprintf(`%s ether saddr %s oifname "%s" ct direction original ct state new,established`, src, c.Profile.Selected.MAC, clientName)
		reply := fmt.Sprintf(`iifname "%s" oifname "%s" %s daddr %s ct direction reply ct state established,related`, clientName, a.LAN, f.proto, f.source)
		for _, match := range []string{allow, reply} {
			fmt.Fprintf(&b, "add rule inet %s transit %s counter return\ninsert rule inet %s forward %s counter accept comment %q\n", clientTable, match, edge, match, c.tag())
		}
		fmt.Fprintf(&b, "add rule inet %s transit %s counter drop\n", clientTable, src)
		fmt.Fprintf(&b, "add rule inet %s tunnel_nat %s oifname %q counter masquerade\n", clientTable, src, clientName)
	}
	fmt.Fprintf(&b, "add rule inet %s transit iifname %q ether saddr %s counter drop\n", clientTable, a.LAN, c.Profile.Selected.MAC)
	fmt.Fprintf(&b, "add rule inet %s transit iifname %q counter drop\nadd rule inet %s transit oifname %q counter drop\n", clientTable, clientName, clientTable, clientName)
	return b.String()
}

func (c clientState) checkScope(a roles.Resolver) error { return c.checkClientScope(a, false) }

func (c clientState) checkClientScope(a roles.Resolver, recovering bool) error {
	p := c.Profile
	if !roles.ValidInterfaceName(a.LAN) || !roles.ValidInterfaceName(a.WAN) || a.LAN == a.WAN || a.Management == a.LAN || a.Management == a.WAN {
		return conflict
	}
	rules, e := command(nil, nft, "-s", "list", "ruleset")
	if e != nil || !strings.Contains(rules, "table inet "+edge+" {") || !strings.Contains(rules, "iifname @wan_devices counter drop") {
		return conflict
	}
	if recovering {
		// The separate runtime inspection verifies this exact existing owner.
		rules = strings.Replace(rules, "table inet "+clientTable+" {", "", 1)
		rules = strings.ReplaceAll(rules, fmt.Sprintf("comment %q", c.tag()), "")
	}
	for _, part := range []string{"b5_transparent", "b5_vpn_", "b5_failover", "b5_zapret", "mark ", "flowtable ", " dnat to ", "jump zone_policy", "jump device_internet"} {
		if strings.Contains(rules, part) {
			return conflict
		}
	}
	iface, err := net.InterfaceByName(a.LAN)
	if err != nil || len(iface.HardwareAddr) != 6 || iface.HardwareAddr.String() == p.Selected.MAC {
		return conflict
	}
	lan, e := networks(a.LAN)
	if e != nil {
		return conflict
	}
	for _, addr := range []netip.Addr{p.Selected.IPv4, p.Selected.IPv6} {
		if !addr.IsValid() {
			continue
		}
		connected := false
		for _, prefix := range lan {
			if prefix.Contains(addr) && prefix.Addr() != addr && prefix.Masked().Addr() != addr {
				connected = true
			}
		}
		if !connected {
			return conflict
		}
	}
	return nil
}

func (c clientState) preflight(a roles.Resolver, resolver netip.Addr) error {
	if err := c.checkScope(a); err != nil {
		return err
	}
	p := c.Profile
	path, e := command(nil, ip, "-4", "route", "get", p.Endpoint.Addr().String())
	if e != nil || !strings.Contains(path, " dev "+a.WAN+" ") {
		return conflict
	}
	lan, e := networks(a.LAN)
	if e != nil {
		return conflict
	}
	for _, prefix := range lan {
		if prefix.Contains(p.Endpoint.Addr()) || prefix.Contains(resolver) || prefix.Contains(p.Tunnel4) || prefix.Contains(p.Tunnel6) {
			return conflict
		}
	}
	if resolver.IsValid() {
		path, err := command(nil, ip, "-4", "route", "get", resolver.String())
		if err != nil || strings.HasPrefix(path, "local ") || strings.Contains(path, " dev lo ") {
			return conflict
		}
	}
	for _, f := range c.families() {
		lines, e := command(nil, ip, f.flag, "rule", "show")
		if e != nil || strings.Contains(lines, "lookup "+clientID) {
			return conflict
		}
		for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
			first, _, _ := strings.Cut(line, ":")
			pref, e := strconv.Atoi(first)
			if e != nil || pref > 0 && pref <= 24161 {
				return conflict
			}
		}
		routes, e := command(nil, ip, f.flag, "route", "show", "table", "all")
		if e != nil || strings.Contains(routes, "table "+clientID+" ") {
			return conflict
		}
		for _, word := range strings.Fields(routes) {
			if word == f.inside || word == f.source {
				return conflict
			}
			prefix, e := netip.ParsePrefix(word)
			if e == nil && prefix.Bits() > 0 && prefix.Contains(netip.MustParseAddr(f.inside)) {
				return conflict
			}
		}
	}
	return nil
}

func (c clientState) status(a roles.Resolver) ClientStatus { return c.inspectRuntime(a, nil) }

// networkd may remove policy rules during a WAN reconfiguration.
// Collect only missing entries. A duplicate or another owner at a
// reserved priority makes the whole repair ineligible.
type clientRepair struct {
	edgeMissing bool
	missing     [][]string
}

func (r *clientRepair) checkRule(flag string, args []string, want bool) bool {
	output, err := command(nil, ip, flag, "rule", "show", "pref", args[1])
	if err != nil {
		return false
	}
	actual := strings.Join(strings.Fields(output), " ")
	if actual != "" {
		return want && actual == args[1]+": "+strings.Join(args[2:], " ")
	}
	if !want {
		return true
	}
	if r == nil {
		return false
	}
	r.missing = append(r.missing, append([]string{flag, "rule", "add"}, args...))
	return true
}

func (c clientState) inspectRuntime(a roles.Resolver, repair *clientRepair) ClientStatus {
	st := ClientStatus{Revision: c.Revision, Probe: "not_run"}
	p, keys, err := parseClient(c.Config, c.Profile.Selected)
	if c.Config != "" {
		st.Profile = &c.Profile
		st.PSKSet = keys.hasPSK()
		st.IPv6Policy = "blocked"
		if p.Tunnel6.IsValid() {
			st.IPv6Policy = "tunnel"
		}
		st.Resolver = p.DNS
		st.DNSSource = "none"
		if p.DNS.IsValid() {
			st.DNSSource = "profile"
		}
	}
	link, linkErr := net.InterfaceByName(clientName)
	tables, e := command(nil, nft, "list", "tables")
	g, guardErr := c.readGuard(a, tables)
	st.KillSwitch = "off"
	if e != nil || guardErr != nil {
		st.KillSwitch = "unknown"
		st.Stale = true
		return st
	}
	if g.present() {
		st.guard = g
		st.KillSwitch = "blocked"
		st.Revision += "-guard-" + g.nonce
		if g.index != 0 {
			st.KillSwitch = "tunnel_only"
		}
	}
	present := strings.Contains(tables, "table inet "+clientTable+"\n")
	if linkErr != nil && !present && g.index == 0 {
		return st
	}
	st.Stale = true
	if linkErr != nil || !present || link.Flags&net.FlagUp == 0 || !owns(clientName, c.tag()) || c.Config == "" {
		return st
	}
	if p.Selected.Mode == "kill" && (!g.present() || g.index != link.Index && !(repair != nil && g.index == 0)) {
		return st
	}
	d, e := device(clientName)
	if err != nil || p != c.Profile || !p.Valid() || e != nil || len(d.Peers) != 1 || d.PublicKey != keys.local.PublicKey() || d.Peers[0].PublicKey != keys.remote || d.FirewallMark != 0 {
		return st
	}
	peer := d.Peers[0]
	if peer.PresharedKey != keys.psk || len(peer.AllowedIPs) != len(c.families()) {
		return st
	}
	seen := map[string]bool{}
	for _, prefix := range peer.AllowedIPs {
		seen[prefix.String()] = true
	}
	if !seen[default4] || seen["::/0"] != p.Tunnel6.IsValid() {
		return st
	}
	addrs, addrErr := networks(clientName)
	if addrErr != nil {
		return st
	}
	assigned := map[string]bool{}
	for _, prefix := range addrs {
		if prefix.Addr().Is6() && !p.Tunnel6.IsValid() && prefix.Addr().IsGlobalUnicast() {
			return st
		}
		assigned[prefix.String()] = true
	}
	if !assigned[c.Profile.Tunnel4.String()+"/32"] || p.Tunnel6.IsValid() && !assigned[p.Tunnel6.String()+"/128"] {
		return st
	}
	if peer.Endpoint == nil || peer.Endpoint.String() != c.Profile.Endpoint.String() || peer.PersistentKeepaliveInterval != time.Duration(c.Profile.Keepalive)*time.Second {
		return st
	}
	body, e := command(nil, nft, "-nn", "-s", "list", "table", "inet", clientTable)
	refs, h := handles(c.tag())
	if e != nil || !strings.Contains(body, "chain owner_"+c.Revision) || h != nil {
		return st
	}
	if len(refs) != 2*len(c.families()) {
		if repair == nil || len(refs) != 0 {
			return st
		}
		repair.edgeMissing = true
	}
	for _, f := range c.families() {
		if !repair.checkRule(f.flag, f.rule(a.LAN), true) {
			return st
		}
		rt, e := command(nil, ip, f.flag, "route", "show", "table", clientID)
		if e != nil || strings.Count(strings.TrimSpace(rt), "\n") != 0 || !strings.HasPrefix(rt, "default dev "+clientName) {
			return st
		}
	}
	resolver, err := p.liveResolver(body, a.LAN)
	if err != nil {
		return st
	}
	if resolver.IsValid() && !p.DNS.IsValid() {
		st.DNSSource = "selected"
		st.Resolver = resolver
	}
	if !repair.checkRule("-4", c.probeRule(), resolver.IsValid()) {
		return st
	}
	st.Active, st.Stale = true, false
	st.Revision += "-active"
	if !peer.LastHandshakeTime.IsZero() {
		age := max(int64(0), int64(time.Since(peer.LastHandshakeTime).Seconds()))
		st.HandshakeAge = &age
	}
	st.RX, st.TX = peer.ReceiveBytes, peer.TransmitBytes
	return st
}

func (c clientState) probeRule() []string {
	return []string{"pref", "24161", "from", c.Profile.Tunnel4.String(), "lookup", clientID}
}
func (c clientState) start(ctx context.Context, a roles.Resolver, choice string) (result error) {
	p, keys, err := parseClient(c.Config, c.Profile.Selected)
	if err != nil || p != c.Profile || !p.Valid() {
		return invalid
	}
	resolver, err := p.resolveDNS(choice)
	if err != nil {
		return err
	}
	if e := c.preflight(a, resolver); e != nil {
		return e
	}
	// Strict forwarding must be blocked before creating any tunnel object.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.closeGuard(a); err != nil {
		return err
	}
	if e := startIP(ctx, "link", "add", clientName, "type", "wireguard"); e != nil {
		return conflict
	}
	var undo [][]string
	installed := false
	defer func() {
		if result == nil {
			return
		}
		result = errors.Join(result, c.closeGuard(a))
		for i := len(undo) - 1; i >= 0; i-- {
			_, err := command(nil, ip, undo[i]...)
			result = errors.Join(result, err)
		}
		_, err := command(nil, ip, "link", "del", clientName)
		result = errors.Join(result, err)
		if installed && err == nil {
			result = errors.Join(result, c.removeRules())
		}
	}()
	if e := startIP(ctx, "link", "set", clientName, "alias", c.tag()); e != nil {
		return e
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if e := batch(c.rules(a, resolver)); e != nil {
		return e
	}
	installed = true
	interval := time.Duration(p.Keepalive) * time.Second
	peer := wgtypes.PeerConfig{PublicKey: keys.remote, Endpoint: net.UDPAddrFromAddrPort(p.Endpoint), PersistentKeepaliveInterval: &interval, ReplaceAllowedIPs: true}
	if keys.hasPSK() {
		peer.PresharedKey = &keys.psk
	}
	for _, cidr := range strings.Split(p.Allowed, ", ") {
		_, prefix, _ := net.ParseCIDR(cidr)
		peer.AllowedIPs = append(peer.AllowedIPs, *prefix)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if e := setDevice(clientName, wgtypes.Config{PrivateKey: &keys.local, ReplacePeers: true, Peers: []wgtypes.PeerConfig{peer}}); e != nil {
		return e
	}
	for _, family := range c.families() {
		addr := netip.MustParseAddr(family.inside)
		args := []string{"address", "add", netip.PrefixFrom(addr, addr.BitLen()).String(), "dev", clientName}
		path := "ipv4/conf/b5wgc/forwarding"
		if addr.Is6() {
			args = append(args, "nodad")
			path = "ipv6/conf/b5wgc/forwarding"
		}
		if e := startIP(ctx, args...); e != nil {
			return e
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if e := os.WriteFile("/proc/sys/net/"+path, []byte("1\n"), 0); e != nil {
			return e
		}
	}
	if e := startIP(ctx, "link", "set", clientName, "up"); e != nil {
		return e
	}
	addRule := func(flag string, args []string) error {
		if e := startIP(ctx, append([]string{flag, "rule", "add"}, args...)...); e != nil {
			return e
		}
		undo = append(undo, append([]string{flag, "rule", "del"}, args...))
		return nil
	}
	for _, f := range c.families() {
		if e := startIP(ctx, f.flag, "route", "add", "default", "dev", clientName, "table", clientID); e != nil {
			return e
		}
		if e := addRule(f.flag, f.rule(a.LAN)); e != nil {
			return e
		}
	}
	if resolver.IsValid() {
		if e := addRule("-4", c.probeRule()); e != nil {
			return e
		}
	}
	if p.Selected.Mode == "kill" {
		iface, err := net.InterfaceByName(clientName)
		if err != nil {
			return stale
		}
		tables, err := command(nil, nft, "list", "tables")
		if err != nil {
			return stale
		}
		g, err := c.readGuard(a, tables)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err = c.setGuard(a, g, iface.Index); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if st := c.status(a); !st.Active || st.Resolver != resolver {
		return stale
	}
	return ctx.Err()
}
func (c clientState) removeRules() error {
	body, e := command(nil, nft, "-s", "list", "table", "inet", clientTable)
	if e != nil || !strings.Contains(body, "chain owner_"+c.Revision) {
		return conflict
	}
	refs, e := handles(c.tag())
	if e != nil {
		return e
	}
	return batch(strings.Join(refs, "") + "delete table inet " + clientTable + "\n")
}
func (c clientState) stop(a roles.Resolver) error {
	if err := c.closeGuard(a); err != nil {
		return err
	}
	body, e := command(nil, nft, "-s", "list", "table", "inet", clientTable)
	if e != nil || !strings.Contains(body, "chain owner_"+c.Revision) {
		return conflict
	}
	_, linkErr := net.InterfaceByName(clientName)
	if linkErr == nil && !owns(clientName, c.tag()) {
		return conflict
	}
	remove := func(flag string, args []string) error {
		line, e := command(nil, ip, flag, "rule", "show", "pref", args[1])
		if e != nil || strings.TrimSpace(line) == "" {
			return e
		}
		_, e = command(nil, ip, append([]string{flag, "rule", "del"}, args...)...)
		return e
	}
	for _, f := range c.families() {
		if e := remove(f.flag, f.rule(a.LAN)); e != nil {
			return e
		}
	}
	if e := remove("-4", c.probeRule()); e != nil {
		return e
	}
	if linkErr == nil {
		if _, e := command(nil, ip, "link", "del", clientName); e != nil {
			return e
		}
	}
	return c.removeRules()
}
