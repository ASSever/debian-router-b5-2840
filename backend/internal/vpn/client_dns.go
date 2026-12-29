package vpn

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// A runtime choice belongs to the active policy only. It never rewrites the
// imported profile, the router's resolver or the other clients' DHCP options.
func (p ClientProfile) resolveDNS(choice string) (netip.Addr, error) {
	addr := p.DNS
	if choice != "" {
		if addr.IsValid() {
			return netip.Addr{}, conflict
		}
		var err error
		addr, err = netip.ParseAddr(choice)
		if err != nil {
			return netip.Addr{}, invalid
		}
	}
	if !addr.IsValid() && p.Selected.Mode == "fallback" {
		return addr, nil
	}
	if !ipv4(addr) || addr == p.Endpoint.Addr() || addr == p.Selected.IPv4 || addr == p.Tunnel4 ||
		addr == netip.MustParseAddr("255.255.255.255") {
		return netip.Addr{}, invalid
	}
	return addr, nil
}

// Match before the general tunnel allowance. Unspecified DNS means no
// conventional DNS service. Do not silently use the router or the WAN.
func (c clientState) dnsRules(b *strings.Builder, lan string, addr netip.Addr) {
	src := fmt.Sprintf("iifname %q ether saddr %s", lan, c.Profile.Selected.MAC)
	add := func(rule string) {
		fmt.Fprintf(b, "add rule inet %s transit %s %s counter drop\n", clientTable, src, rule)
	}
	add("meta l4proto { tcp, udp } th dport 853")
	if addr.IsValid() {
		add("meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53")
		add("ip daddr != " + addr.String() + " meta l4proto { tcp, udp } th dport 53")
	} else {
		add("meta l4proto { tcp, udp } th dport 53")
	}
}

// nft -nn reports numeric nfproto (IPv6 = 10) and l4proto (TCP = 6, UDP = 17).
// Derive the session address from the actual stateless nft rule. Missing
// or ambiguous selectors are drift, never a request to choose a default.
func (p ClientProfile) liveResolver(body, lan string) (netip.Addr, error) {
	src := fmt.Sprintf("iifname %q ether saddr %s", lan, p.Selected.MAC)
	var candidate string
	count := 0
	rules := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		rule, ok := strings.CutPrefix(strings.TrimSpace(line), src+" ")
		if !ok {
			continue
		}
		rules[rule] = true
		if rule == "meta l4proto { 6, 17 } th dport 53 counter drop" {
			count++
		}
		if addr, ok := strings.CutPrefix(rule, "ip daddr != "); ok {
			addr, ok = strings.CutSuffix(addr, " meta l4proto { 6, 17 } th dport 53 counter drop")
			if !ok {
				return netip.Addr{}, stale
			}
			candidate = addr
			count++
		}
	}
	if count != 1 || !rules["counter drop"] || !rules["meta l4proto { 6, 17 } th dport 853 counter drop"] {
		return netip.Addr{}, stale
	}
	if candidate != "" && !rules["meta nfproto 10 meta l4proto { 6, 17 } th dport 53 counter drop"] {
		return netip.Addr{}, stale
	}
	if p.DNS.IsValid() {
		if candidate != p.DNS.String() {
			return netip.Addr{}, stale
		}
		return p.DNS, nil
	}
	return p.resolveDNS(candidate)
}

// Probe the selected resolver on its own path. A recent handshake does
// not establish DNS health. A truncated UDP reply requires TCP.
func probeDNS(source, resolver netip.Addr) bool {
	if !ipv4(source) || !ipv4(resolver) {
		return false
	}
	deadline := time.Now().Add(2500 * time.Millisecond)
	var id [2]byte
	rand.Read(id[:])
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET}}}
	data, err := q.Pack()
	if err != nil {
		return false
	}
	for _, network := range []string{"udp4", "tcp4"} {
		response, err := exchangeDNS(network, source, resolver, data, deadline)
		if err != nil {
			return false
		}
		var parser dnsmessage.Parser
		header, err := parser.Start(response)
		if err != nil || !header.Response || header.ID != q.ID || header.OpCode != 0 {
			return false
		}
		question, err := parser.Question()
		if err != nil || question != q.Questions[0] {
			return false
		}
		if header.Truncated && network == "udp4" {
			continue
		}
		var msg dnsmessage.Message
		return !header.Truncated && header.RCode == dnsmessage.RCodeSuccess && msg.Unpack(response) == nil && len(msg.Questions) == 1
	}
	return false
}

func exchangeDNS(network string, source, resolver netip.Addr, q []byte, deadline time.Time) ([]byte, error) {
	local := netip.AddrPortFrom(source, 0)
	d := net.Dialer{Deadline: deadline, LocalAddr: net.UDPAddrFromAddrPort(local)}
	if network == "tcp4" {
		d.LocalAddr = net.TCPAddrFromAddrPort(local)
		q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	}
	conn, err := d.Dial(network, netip.AddrPortFrom(resolver, 53).String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err = conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	if network == "tcp4" {
		if _, err = io.ReadFull(conn, buf[:2]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(buf))
		if n < 12 || n > len(buf) {
			return nil, invalid
		}
		_, err = io.ReadFull(conn, buf[:n])
		return buf[:n], err
	}
	n, err := conn.Read(buf)
	return buf[:n], err
}
