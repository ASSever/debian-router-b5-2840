package vpn

import (
	"crypto/rand"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// Only the VPN writer owns this table. It lives outside both the peer's
// table and the regenerable edge firewall. No saved profile implies consent
// to remove it. The owner nonce changes with each kernel transaction.
const guardTable = "b5_wireguard_guard"

type clientGuard struct {
	nonce  string
	legacy bool // Accepted only by the boot migrator, never by the client CLI.
	index  int  // 0 denies all forwarding. Otherwise bind to a specific kernel link.
}

func (g clientGuard) present() bool { return g.nonce != "" }
func (g clientGuard) owner() string { return fmt.Sprintf("owner_%s_%d", g.nonce, g.index) }

func (g clientGuard) deleteRules() string {
	if !g.present() {
		return ""
	}
	// Require the observed owner in the same atomic batch as deletion.
	return fmt.Sprintf("delete chain inet %s %s\ndelete table inet %s\n", guardTable, g.owner(), guardTable)
}

func (s Selection) guardRules(lan string, g clientGuard, link string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n chain %s {\n }\n", guardTable, g.owner())
	b.WriteString(` chain local {
  udp sport 68 udp dport 67 return
  udp sport 546 udp dport 547 return
  icmp type 8 return
  icmpv6 type { 128, 133, 135, 136 } return
  counter drop
 }
`)
	// Neither reusing an interface name nor recycling its index should
	// pass a packet. Check name, index and WireGuard kind in the kernel.
	for _, direction := range []struct{ name, iface string }{{"outbound", "oif"}, {"inbound", "iif"}} {
		fmt.Fprintf(&b, " chain %s {\n", direction.name)
		if g.index > 0 {
			fmt.Fprintf(&b, "  %[1]s %[2]s %[1]sname %[3]q meta %[1]skind \"wireguard\" return\n", direction.iface, link, clientName)
		}
		b.WriteString("  counter drop\n }\n")
	}
	sources := []string{"ether saddr " + s.MAC, "ip saddr " + s.IPv4.String()}
	if s.IPv6.IsValid() {
		sources = append(sources, "ip6 saddr "+s.IPv6.String())
	}
	for _, hook := range []struct{ name, target string }{{"input", "local"}, {"forward", "outbound"}} {
		fmt.Fprintf(&b, " chain %s {\n  type filter hook %s priority -20; policy accept;\n", hook.name, hook.name)
		for _, source := range sources {
			fmt.Fprintf(&b, "  iifname %q %s jump %s\n", lan, source, hook.target)
		}
		if hook.name == "forward" {
			for _, address := range sources[1:] {
				fmt.Fprintf(&b, "  oifname %q %s jump inbound\n", lan, strings.Replace(address, "saddr", "daddr", 1))
			}
		}
		b.WriteString(" }\n")
	}
	// The LAN can receive queued packets before the connected route is
	// published. Never echo their payload through the default route. Also
	// check the final egress for known client addresses after the FIB lookup.
	if !g.legacy {
		fmt.Fprintf(&b, ` chain echo_path {
  type filter hook input priority -21; policy accept;
  iifname %[1]q icmp type 8 fib saddr oifname != %[1]q counter drop
  iifname %[1]q icmpv6 type 128 fib saddr oifname != %[1]q counter drop
 }
 chain replies {
  type filter hook postrouting priority -20; policy accept;
`, lan)
		for _, address := range sources[1:] {
			fmt.Fprintf(&b, "  oifname != %q %s counter drop\n", lan, strings.Replace(address, "saddr", "daddr", 1))
		}
		b.WriteString(" }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

var guardOwner = regexp.MustCompile(`\bchain owner_([0-9a-f]{32})_([0-9]{1,10}) \{`)

// Compare the entire stateless table, including priority, rule order and
// verdicts. A matching name alone authorizes neither use nor removal.
func (s Selection) inspectGuard(lan, body string) (clientGuard, error) {
	return s.inspectGuardLayout(lan, body, false)
}

func (s Selection) inspectGuardLayout(lan, body string, legacy bool) (clientGuard, error) {
	m := guardOwner.FindStringSubmatch(body)
	if m == nil || s.Mode != "kill" || !roles.ValidInterfaceName(lan) {
		return clientGuard{}, stale
	}
	n, err := strconv.ParseUint(m[2], 10, 31)
	if err != nil {
		return clientGuard{}, stale
	}
	g := clientGuard{nonce: m[1], index: int(n), legacy: legacy}
	link := m[2]
	if g.index != 0 {
		// nft prints an existing ifindex by name even with numeric output.
		if iface, e := net.InterfaceByIndex(g.index); e == nil {
			if iface.Name != clientName {
				return clientGuard{}, stale
			}
			link = strconv.Quote(clientName)
		}
	}
	canonical := func(raw string) string { return strings.Join(strings.Fields(raw), " ") }
	if canonical(s.guardRules(lan, g, link)) != canonical(body) {
		return clientGuard{}, stale
	}
	return g, nil
}

func (c clientState) readGuard(a roles.Resolver, tables string) (clientGuard, error) {
	p, err := readPolicy(GuardPath)
	if err != nil || hasTable(tables, holdTable) {
		return clientGuard{}, stale
	}
	if !hasTable(tables, guardTable) && p == (bootPolicy{}) {
		return clientGuard{}, nil
	}
	if !c.Profile.Valid() || p != (bootPolicy{a.LAN, c.Profile.Selected}) || !hasTable(tables, guardTable) {
		return clientGuard{}, stale
	}
	return p.inspect(tables)
}

func (c clientState) setGuard(a roles.Resolver, prior clientGuard, index int) (clientGuard, error) {
	if c.Profile.Selected.Mode != "kill" || !c.Profile.Valid() || !roles.ValidInterfaceName(a.LAN) || a.LAN == a.Management || a.LAN == a.WAN {
		return clientGuard{}, invalid
	}
	if index < 0 || index > 0 && (!prior.present() || !owns(clientName, c.tag())) {
		return clientGuard{}, conflict
	}
	p := bootPolicy{a.LAN, c.Profile.Selected}
	if err := p.commit(GuardPath); err != nil {
		return clientGuard{}, err
	}
	return p.replace(prior, index)
}

func (p bootPolicy) replace(prior clientGuard, index int) (clientGuard, error) {
	if !p.valid() {
		return clientGuard{}, invalid
	}
	if prior.present() && !prior.legacy && prior.index == index {
		return prior, nil
	}
	g := clientGuard{nonce: fmt.Sprintf("%x", []byte(rand.Text())[:16]), index: index}
	rules := prior.deleteRules() + "create table inet " + guardTable + "\n" + p.Client.guardRules(p.LAN, g, strconv.Itoa(index))
	if err := batch(rules); err != nil {
		return clientGuard{}, err
	}
	live, err := p.inspect("table inet " + guardTable + "\n")
	if err != nil || live != g {
		return clientGuard{}, stale
	}
	return g, nil
}

// The link may already have disappeared. Re-read the owner before closing
// the exception, including during cleanup of a partially applied start.
func (c clientState) closeGuard(a roles.Resolver) error {
	if c.Profile.Selected.Mode != "kill" {
		return nil
	}
	tables, err := command(nil, nft, "list", "tables")
	if err != nil {
		return stale
	}
	g, err := c.readGuard(a, tables)
	if err != nil {
		return err
	}
	_, err = c.setGuard(a, g, 0)
	return err
}
