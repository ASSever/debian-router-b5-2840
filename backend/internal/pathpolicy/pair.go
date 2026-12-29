package pathpolicy

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Pair describes an isolated policy router with three distinct downstream
// namespaces. The VPN and proxy never run in the classifier's network stack.
type Pair struct {
	Generation uint32     `json:"generation"`
	Ingress    string     `json:"ingress"`
	VPN        Attachment `json:"vpn"`
	Proxy      Attachment `json:"proxy"`
	Plain      Attachment `json:"plain"`
}

type Attachment struct {
	Profile   string `json:"profile"`
	Revision  string `json:"revision"`
	Endpoint  string `json:"endpoint"`
	Index     int    `json:"index"`
	Namespace int    `json:"namespace"`
}

type Exit struct {
	Device string
	Mark   string
	Table  string
	Attachment
}

func (p Pair) Exits() []Exit {
	return []Exit{
		{"b5pairwg", "0x20000000", "24160", p.VPN},
		{"b5pairproxy", "0x10000000", "24170", p.Proxy},
		{"b5pairplain", "0x80000000", "main", p.Plain},
	}
}

var revision = regexp.MustCompile("^[0-9a-f]{32}([0-9a-f]{32})?$")

func (s Snapshot) validatePair(profiles map[string]Profile) string {
	p := s.Pair
	if p.Generation == 0 || !device.MatchString(p.Ingress) || p.Ingress == "lo" || s.Packet.Zone != "lan" ||
		len(s.Occupied) != 0 || len(s.Rules) > 48 || len(s.Guards) == 0 || s.Sources != nil || s.DNS != nil {
		return "invalid_pair"
	}
	if len(profiles) != 3 && len(profiles) != 4 || profiles[p.VPN.Profile].Engine != "wireguard" ||
		profiles[p.Proxy.Profile].Engine != "tun" || profiles[p.Plain.Profile].Kind != Direct {
		return "incompatible_engines"
	}
	for id, profile := range profiles {
		if id != p.VPN.Profile && id != p.Proxy.Profile && id != p.Plain.Profile && profile.Kind != Block {
			return "incompatible_engines"
		}
	}
	links, spaces := map[int]bool{}, map[int]bool{}
	for i, x := range p.Exits() {
		if x.Device == p.Ingress || x.Index < 2 || x.Index > 2147483647 || x.Namespace < 0 || x.Namespace > 2147483647 || links[x.Index] || spaces[x.Namespace] {
			return "exit_collision"
		}
		if i < 2 {
			if !revision.MatchString(x.Revision) || !address(x.Endpoint) {
				return "invalid_attachment"
			}
		} else if x.Revision != "" || x.Endpoint != "" {
			return "invalid_attachment"
		}
		links[x.Index], spaces[x.Namespace] = true, true
	}
	if p.VPN.Endpoint == p.Proxy.Endpoint || netip.MustParseAddr(p.VPN.Endpoint).IsLoopback() {
		return "invalid_attachment"
	}
	for _, g := range s.Guards {
		if g.Profile != p.VPN.Profile || len(g.Addresses) == 0 || len(g.Addresses) > 2 {
			return "invalid_guard"
		}
	}
	macs := map[string]string{}
	for _, r := range s.Rules {
		if r.Zone != "lan" || !validMAC(r.MAC) || !address(r.Source) || !address(r.Destination) || r.Port != 0 ||
			!netip.MustParseAddr(r.Source).IsGlobalUnicast() || !netip.MustParseAddr(r.Destination).IsGlobalUnicast() ||
			strings.Contains(r.Source, ":") != strings.Contains(r.Destination, ":") || r.Source == r.Destination ||
			macs[r.Source] != "" && macs[r.Source] != r.MAC {
			return "invalid_pair_rule"
		}
		macs[r.Source] = r.MAC
	}
	return ""
}

// PairWitness binds diagnostics to this complete classification policy. The
// packet is a simulation input. The separate CAS owner deliberately survives
// policy changes, so an old projection remains replaceable without a migration.
func (s Snapshot) PairWitness() string {
	s.Packet = Packet{}
	raw, _ := json.Marshal(s)
	return fmt.Sprintf("policy_%x", sha256.Sum256(raw))
}

// Permission is checked on every original packet. New connections obtain a
// path mark. If the verdict changes, a preexisting flow cannot cross exits.
// All other forwarded packets are denied, including address aliases, old
// conntrack entries and traffic arriving from a different transport.
func (s Snapshot) PairBatch() (string, error) {
	if s.Pair == nil {
		return "", errors.New("missing_isolation")
	}
	targets, why := s.validate()
	if why != "" {
		return "", errors.New(why)
	}
	p := *s.Pair
	gen := p.Generation
	p.Generation = 0
	raw, _ := json.Marshal(struct {
		Layout Pair
		Guards []Guard
	}{p, s.Guards})
	owner := fmt.Sprintf("pair_%x", sha256.Sum256(raw))
	var b strings.Builder
	if gen > 1 {
		fmt.Fprintf(&b, "delete chain inet b5_pair %s_%d\ndelete table inet b5_pair\n", owner, gen-1)
	}
	fmt.Fprintf(&b, `create table inet b5_pair
add chain inet b5_pair %s_%d
add chain inet b5_pair choose { type filter hook prerouting priority -151; policy accept; }
add chain inet b5_pair gate { type filter hook forward priority -155; policy drop; }
add chain inet b5_pair local { type filter hook input priority -155; policy accept; }
add chain inet b5_pair translate { type nat hook postrouting priority srcnat; policy accept; }
`, owner, gen)
	fmt.Fprintf(&b, "add chain inet b5_pair %s\n", s.PairWitness())
	for _, g := range s.Guards {
		matches := []string{"ether saddr " + g.MAC}
		for _, ip := range g.Addresses {
			matches = append(matches, afName(ip)+" saddr "+ip)
		}
		for _, key := range matches {
			fmt.Fprintf(&b, `add rule inet b5_pair local iifname %q %s meta l4proto { tcp, udp } th dport { 53, 853 } counter drop
`, p.Ingress, key)
		}
	}
	seen := map[Packet]bool{}
	for _, r := range s.Rules {
		for _, proto := range []string{"tcp", "udp"} {
			pkt := Packet{Zone: "lan", Source: r.Source, MAC: r.MAC, Destination: r.Destination, Protocol: proto, Port: 443}
			if seen[pkt] {
				continue
			}
			seen[pkt] = true
			s.Packet = pkt
			d := s.decide(targets, nil)
			if d.Path == Block || d.Path == Local {
				continue
			}
			for _, x := range p.Exits() {
				if x.Profile == d.Target {
					p.entry(&b, pkt, x, d.Rule)
				}
			}
		}
	}
	for _, x := range p.Exits() {
		fmt.Fprintf(&b, "add rule inet b5_pair translate oifname %q ct mark %s counter masquerade\n", x.Device, x.Mark)
	}
	return b.String(), nil
}

func afName(ip string) string {
	if strings.Contains(ip, ":") {
		return "ip6"
	}
	return "ip"
}

func (p Pair) entry(b *strings.Builder, pkt Packet, x Exit, rule string) {
	af := afName(pkt.Source)
	match := fmt.Sprintf("iifname %q ether saddr %s %s saddr %s %s daddr %s meta l4proto %s ct direction original",
		p.Ingress, pkt.MAC, af, pkt.Source, af, pkt.Destination, pkt.Protocol)
	fmt.Fprintf(b, `add rule inet b5_pair choose %s fib daddr type != local ct state new ct mark 0 meta mark 0 ct mark set %s
add rule inet b5_pair choose %s fib daddr type != local ct mark %s meta mark 0 meta mark set %s
`, match, x.Mark, match, x.Mark, x.Mark)
	fmt.Fprintf(b, `add rule inet b5_pair gate %s meta mark %s ct mark %s oif %d oifname %q meta oifkind "veth" counter accept comment %q
add rule inet b5_pair gate iif %d iifname %q meta iifkind "veth" oifname %q %s saddr %s %s daddr %s meta l4proto %s ct direction reply ct state established ct mark %s counter accept
`, match, x.Mark, x.Mark, x.Index, x.Device, rule, x.Index, x.Device, p.Ingress, af, pkt.Destination, af, pkt.Source, pkt.Protocol, x.Mark)
}
