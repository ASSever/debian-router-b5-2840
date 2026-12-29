package vpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const nft = "/usr/sbin/nft"
const ip = "/usr/sbin/ip"
const table = "b5_vpn_server"

func command(body []byte, exe string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Stdin = bytes.NewReader(body)
	raw, err := cmd.Output()
	if err != nil {
		return "", errors.New("vpn_command_failed")
	}
	return string(raw), nil
}

// Do not kill ip between a successful mutation and recording its undo.
// The next step checks for cancellation. Undo uses an independent deadline.
func startIP(ctx context.Context, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := command(nil, ip, args...)
	return err
}

func batch(rules string) error {
	if _, err := command([]byte(rules), nft, "-c", "-f", "-"); err != nil {
		return errors.New("vpn_rules_invalid")
	}
	_, err := command([]byte(rules), nft, "-f", "-")
	return err
}
func networks(dev string) ([]netip.Prefix, error) {
	iface, err := net.InterfaceByName(dev)
	if err != nil {
		return nil, stale
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, stale
	}
	var out []netip.Prefix
	for _, v := range addrs {
		p, e := netip.ParsePrefix(v.String())
		if e != nil {
			return nil, stale
		}
		out = append(out, p)
	}
	return out, nil
}
func serverRulesCompatible() bool {
	rules, err := command(nil, nft, "-s", "list", "ruleset")
	if err != nil || !strings.Contains(rules, "table inet "+edge+" {") || !strings.Contains(rules, "iifname @wan_devices counter drop") || strings.Contains(rules, "b5_vpn_client") || strings.Contains(rules, "b5_transparent") || strings.Contains(rules, "flowtable ") || strings.Contains(rules, "b5_failover") || strings.Contains(rules, "b5_zapret") || strings.Contains(rules, "mark ") || strings.Contains(rules, " dnat to ") {
		return false
	}
	return true
}

func (s state) preflight(a roles.Resolver) error {
	if !roles.ValidInterfaceName(a.WAN) || !roles.ValidInterfaceName(a.LAN) || a.WAN == a.LAN || a.WAN == a.Management || a.LAN == a.Management {
		return conflict
	}
	if !serverRulesCompatible() {
		return conflict
	}
	listeners, e := command(nil, "/usr/bin/ss", "-H", "-uan", "sport", "=", fmt.Sprint(s.Server.Endpoint.Port()))
	if e != nil || strings.TrimSpace(listeners) != "" {
		return errors.New("vpn_port_busy")
	}
	routes, err := command(nil, ip, "-4", "route", "show", "table", "all")
	if err != nil {
		return conflict
	}
	for _, line := range strings.Split(routes, "\n") {
		for _, field := range strings.Fields(line) {
			if p, e := netip.ParsePrefix(field); e == nil && p.Bits() > 0 && p.Overlaps(s.Server.Address) {
				return conflict
			}
			if addr, e := netip.ParseAddr(field); e == nil && s.Server.Address.Contains(addr) {
				return conflict
			}
		}
	}
	return s.checkTargets(a)
}
func (s state) checkTargets(a roles.Resolver) error {
	wan, err := networks(a.WAN)
	if err != nil {
		return err
	}
	found := false
	for _, p := range wan {
		if p.Addr() == s.Server.Endpoint.Addr() {
			found = true
		}
	}
	if !found {
		return errors.New("vpn_endpoint_not_wan")
	}
	for _, p := range s.Peers {
		dev := a.LAN
		if p.Zone == "wan" {
			dev = a.WAN
		}
		path, err := command(nil, ip, "-4", "route", "get", p.Target.String())
		if err != nil || !strings.Contains(path, " dev "+dev+" ") {
			return errors.New("vpn_wrong_zone")
		}
	}
	return nil
}

func (s state) tag() string { return table + "_" + s.Revision }
func (s state) rules(a roles.Resolver) string {
	var b strings.Builder
	endpoint := s.Server.Endpoint
	fmt.Fprintf(&b, `create table inet %[1]s
add chain inet %[1]s owner_%[2]s
add chain inet %[1]s input { type filter hook input priority -10; policy accept; }
add rule inet %[1]s input iifname "%[3]s" counter drop
add rule inet %[1]s input iifname "%[4]s" ip daddr %[5]s udp dport %[6]d counter return
add rule inet %[1]s input udp dport %[6]d counter drop
add chain inet %[1]s output { type filter hook output priority -10; policy accept; }
add rule inet %[1]s output udp sport %[6]d oifname != "%[4]s" counter drop
add chain inet %[1]s transit { type filter hook forward priority -10; policy accept; }
add chain inet %[1]s vpn_nat { type nat hook postrouting priority srcnat - 1; policy accept; }
insert rule inet %[7]s input iifname "%[4]s" ip daddr %[5]s udp dport %[6]d counter accept comment "%[8]s"
`, table, s.Revision, serverName, a.WAN, endpoint.Addr(), endpoint.Port(), edge, s.tag())
	fmt.Fprintf(&b, "add rule inet %s transit ip daddr %s oifname != %q counter drop\n", table, s.Server.Address.Masked(), serverName)
	for _, p := range s.Peers {
		dev := a.LAN
		if p.Zone == "wan" {
			dev = a.WAN
		}
		for _, match := range []string{
			fmt.Sprintf(`iifname "%s" oifname "%s" ip saddr %s ip daddr %s ct direction original ct state new,established`, serverName, dev, p.Allowed.Addr(), p.Target),
			fmt.Sprintf(`iifname "%s" oifname "%s" ip saddr %s ip daddr %s ct direction reply ct state established,related`, dev, serverName, p.Target, p.Allowed.Addr()),
		} {
			fmt.Fprintf(&b, "add rule inet %s transit %s counter return\n", table, match)
			fmt.Fprintf(&b, "insert rule inet %s forward %s counter accept comment %q\n", edge, match, s.tag())
		}
		if p.Zone == "wan" {
			fmt.Fprintf(&b, "add rule inet %s vpn_nat iifname %q oifname %q ip saddr %s ip daddr %s counter masquerade\n", table, serverName, dev, p.Allowed.Addr(), p.Target)
		}
	}
	fmt.Fprintf(&b, "add rule inet %s transit iifname %q counter drop\nadd rule inet %s transit oifname %q counter drop\n", table, serverName, table, serverName)
	return b.String()
}

func device(name string) (*wgtypes.Device, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, stale
	}
	defer c.Close()
	d, err := c.Device(name)
	if err != nil || d.Type != wgtypes.LinuxKernel {
		return nil, stale
	}
	return d, nil
}

func setDevice(name string, cfg wgtypes.Config) error {
	c, err := wgctrl.New()
	if err != nil {
		return stale
	}
	defer c.Close()
	if c.ConfigureDevice(name, cfg) != nil {
		return errors.New("vpn_configuration_failed")
	}
	return nil
}
func (s state) configure() error {
	port := int(s.Server.Endpoint.Port())
	key, _ := wgtypes.ParseKey(s.Key)
	cfg := wgtypes.Config{PrivateKey: &key, ListenPort: &port, ReplacePeers: true}
	for _, p := range s.Peers {
		k, _ := wgtypes.ParseKey(p.Public)
		_, allowed, _ := net.ParseCIDR(p.Allowed.String())
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: k, ReplaceAllowedIPs: true, AllowedIPs: []net.IPNet{*allowed}})
	}
	return setDevice(serverName, cfg)
}

func handles(tag string) ([]string, error) {
	var remove []string
	re := regexp.MustCompile(`comment "` + regexp.QuoteMeta(tag) + `" # handle ([0-9]+)`)
	for _, chain := range []string{"input", "forward"} {
		rules, err := command(nil, nft, "-as", "list", "chain", "inet", edge, chain)
		if err != nil {
			return nil, err
		}
		for _, m := range re.FindAllStringSubmatch(rules, -1) {
			remove = append(remove, "delete rule inet "+edge+" "+chain+" handle "+m[1]+"\n")
		}
	}
	return remove, nil
}
func owns(name, tag string) bool {
	data, err := os.ReadFile("/sys/class/net/" + name + "/ifalias")
	return err == nil && strings.TrimSpace(string(data)) == tag
}
func (s state) status() Status { return s.inspectRuntime(false) }

func (s state) inspectRuntime(edgeLost bool) Status {
	st := Status{Server: s.Server, Revision: s.Revision, Peers: []Stats{}}
	st.Kernel, st.Tools = available()
	for _, p := range s.Peers {
		st.Peers = append(st.Peers, Stats{Name: p.Name, Address: p.Allowed.String(), Target: p.Target.String(), Zone: p.Zone, Exportable: s.Secrets[p.Name] != ""})
	}
	iface, err := net.InterfaceByName(serverName)
	tables, e := command(nil, nft, "list", "tables")
	has := strings.Contains(tables, "table inet "+table+"\n")
	if err != nil && !has && e == nil {
		return st
	}
	st.Stale = true
	if err != nil || !has || s.Server == nil || !owns(serverName, s.tag()) || iface.Flags&net.FlagUp == 0 {
		return st
	}
	route, routeErr := command(nil, ip, "-4", "route", "show", "table", "24224", "exact", s.Server.Address.Masked().String())
	if routeErr != nil || !strings.HasPrefix(route, s.Server.Address.Masked().String()+" dev "+serverName+" ") {
		return st
	}
	addresses, addrErr := networks(serverName)
	if addrErr != nil || len(addresses) != 1 || addresses[0] != s.Server.Address {
		return st
	}
	rules, e := command(nil, nft, "-s", "list", "table", "inet", table)
	records, h := handles(s.tag())
	d, e2 := device(serverName)
	key, _ := wgtypes.ParseKey(s.Key)
	if e != nil || !strings.Contains(rules, "chain owner_"+s.Revision) || h != nil || !matchEdgeCount(len(records), 1+2*len(s.Peers), edgeLost) || e2 != nil || d.PublicKey != key.PublicKey() || d.ListenPort != int(s.Server.Endpoint.Port()) || len(d.Peers) != len(s.Peers) {
		return st
	}
	for i, p := range s.Peers {
		found := false
		for _, peer := range d.Peers {
			if peer.PublicKey.String() != p.Public {
				continue
			}
			if len(peer.AllowedIPs) != 1 || peer.AllowedIPs[0].String() != p.Allowed.String() {
				return st
			}
			found = true
			st.Peers[i].RX, st.Peers[i].TX = peer.ReceiveBytes, peer.TransmitBytes
			if !peer.LastHandshakeTime.IsZero() {
				st.Peers[i].Handshake = peer.LastHandshakeTime.Unix()
			}
		}
		if !found {
			return st
		}
	}
	st.Revision += "-active"
	st.Active, st.Stale = true, false
	return st
}

func (s state) start(ctx context.Context, a roles.Resolver) (result error) {
	if err := s.preflight(a); err != nil {
		return err
	}
	if err := startIP(ctx, "link", "add", serverName, "type", "wireguard"); err != nil {
		return conflict
	}
	installed := false
	defer func() {
		if result == nil {
			return
		}
		if _, err := command(nil, ip, "link", "del", serverName); err != nil {
			result = errors.New("vpn_link_cleanup_failed")
			return
		}
		if installed {
			result = errors.Join(result, s.removeRules())
		}
	}()
	if err := startIP(ctx, "link", "set", serverName, "alias", s.tag()); err != nil {
		return err
	}
	if err := startIP(ctx, "address", "add", s.Server.Address.String(), "dev", serverName); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := batch(s.rules(a)); err != nil {
		return err
	}
	installed = true
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.configure(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+serverName+"/forwarding", []byte("1\n"), 0); err != nil {
		return err
	}
	if err := startIP(ctx, "link", "set", serverName, "up"); err != nil {
		return err
	}
	// LAN replies use the edge PBR table before main. A device route
	// disappears with this owned link, including on failed activation.
	if err := startIP(ctx, "-4", "route", "add", s.Server.Address.Masked().String(), "dev", serverName, "table", "24224"); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.status().Active {
		return stale
	}
	return ctx.Err()
}

func (s state) removal() (string, error) {
	body, err := command(nil, nft, "-s", "list", "table", "inet", table)
	if err != nil || !strings.Contains(body, "chain owner_"+s.Revision) {
		return "", conflict
	}
	entries, err := handles(s.tag())
	if err != nil {
		return "", err
	}
	return strings.Join(entries, "") + "delete table inet " + table + "\n", nil
}
func (s state) removeRules() error {
	rules, err := s.removal()
	if err != nil {
		return err
	}
	return batch(rules)
}
func (s state) stop() error {
	rules, err := s.removal()
	if err != nil {
		return err
	}
	if _, err = command([]byte(rules), nft, "-c", "-f", "-"); err != nil {
		return err
	}
	if _, err := net.InterfaceByName(serverName); err == nil {
		if !owns(serverName, s.tag()) {
			return conflict
		}
		if _, err = command(nil, ip, "link", "del", serverName); err != nil {
			return err
		}
	}
	return batch(rules)
}
