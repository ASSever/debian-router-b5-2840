// Package resolver forwards questions from the LAN dnsmasq to explicit numeric endpoints.
package resolver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const upstreamTimeout = 1500 * time.Millisecond

type Profile struct {
	Filter    *Filter `json:"filter,omitempty"`
	DNSSEC    bool    `json:"dnssec,omitempty"`
	Rules     []Rule  `json:"rules,omitempty"`
	Hostname  string  `json:"hostname,omitempty"`
	Transport string  `json:"transport"`
	Fallback  string  `json:"fallback"`
}

func (p Profile) Valid(primary, backup string) bool {
	if _, ok := p.Filter.compile(); !ok {
		return false
	}
	if !numeric(primary) || !p.validRules() {
		return false
	}
	fallback := "secondary"
	switch p.Transport {
	case "udp", "tcp":
		if p.Hostname != "" {
			return false
		}
	case "dot", "doh":
		if !validHostname(p.Hostname) {
			return false
		}
		fallback = "plaintext"
	default:
		return false
	}
	return p.Fallback == "closed" && backup == "" || p.Fallback == fallback && numeric(backup) && primary != backup
}

func numeric(address string) bool {
	ip := net.ParseIP(address)
	return ip != nil && ip.IsGlobalUnicast() && address == ip.String()
}

type settings struct {
	policy   *policy
	counts   *counters
	Primary  string   `json:"primary"`
	Backup   string   `json:"backup"`
	Resolver *Profile `json:"resolver"`
}

func (s settings) resolve(packet []byte) ([]byte, string) {
	var q dnsmessage.Message
	if len(packet) > 4096 || q.Unpack(packet) != nil || q.Response || q.OpCode != 0 || len(q.Questions) != 1 || q.Questions[0].Class != dnsmessage.ClassINET || len(q.Answers)+len(q.Authorities) != 0 {
		return nil, ""
	}
	for _, opt := range q.Additionals {
		if opt.Header.Type != dnsmessage.TypeOPT {
			return nil, ""
		}
	}
	if len(q.Additionals) > 1 {
		return nil, ""
	}
	client := stripOptions(&q)
	if s.policy.deny(client, q.Questions[0].Name.String()) {
		return refused(q)
	}
	packet, err := q.Pack()
	if err != nil {
		return nil, ""
	}
	if s.Resolver != nil {
		rule, blocked := s.Resolver.selectRule(q.Questions[0].Name.String(), client)
		if blocked {
			return failure(q)
		}
		if rule != nil {
			s = settings{Primary: rule.Server, Resolver: &Profile{Transport: s.Resolver.Transport, Hostname: rule.Hostname, Fallback: "closed"}}
		}
	}
	for _, up := range []struct{ path, ip string }{{"primary", s.Primary}, {"secondary", s.Backup}} {
		if up.ip == "" || up.path == "secondary" && s.Resolver.Fallback != "secondary" && s.Resolver.Fallback != "plaintext" {
			break
		}
		if answer := s.exchange(packet, q.Questions[0], up.ip); answer != nil {
			binary.BigEndian.PutUint16(answer, q.ID)
			return answer, up.path
		}
	}
	return failure(q)
}

func failure(q dnsmessage.Message) ([]byte, string) {
	failure := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure}, Questions: q.Questions}
	answer, _ := failure.Pack()
	return answer, "failed"
}

func (s settings) exchange(packet []byte, question dnsmessage.Question, ip string) []byte {
	// DHCP and role changes may have made an upstream local since apply.
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, addr := range addresses {
		if network, ok := addr.(*net.IPNet); ok && network.IP.Equal(net.ParseIP(ip)) {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), upstreamTimeout)
	defer cancel()
	rand.Read(packet[:2])
	transport := s.Resolver.Transport
	if ip == s.Backup && s.Resolver.Fallback == "plaintext" {
		transport = "udp"
	}
	for {
		var response []byte
		if transport == "udp" || transport == "tcp" {
			response = plain(ctx, transport, ip, packet)
		} else {
			response = s.Resolver.encrypted(ctx, ip, packet)
		}
		var msg dnsmessage.Message
		if len(response) < 12 || binary.BigEndian.Uint16(response) != binary.BigEndian.Uint16(packet) {
			return nil
		}
		if transport == "udp" && response[2]&2 != 0 {
			transport = "tcp"
			continue
		}
		if msg.Unpack(response) != nil || !msg.Response || msg.Truncated || msg.OpCode != 0 || len(msg.Questions) != 1 || msg.Questions[0] != question {
			return nil
		}
		if msg.RCode != dnsmessage.RCodeSuccess && msg.RCode != dnsmessage.RCodeNameError {
			return nil
		}
		// A forwarder's AD bit alone is not proof of local validation.
		response[3] &^= 0x20
		return response
	}
}

func plain(ctx context.Context, transport, ip string, packet []byte) []byte {
	conn, err := (&net.Dialer{}).DialContext(ctx, transport, net.JoinHostPort(ip, "53"))
	if err != nil {
		return nil
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if transport == "tcp" {
		return stream(conn, packet)
	}
	if _, err = conn.Write(packet); err != nil {
		return nil
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func stream(conn net.Conn, packet []byte) []byte {
	if _, err := conn.Write(frame(packet)); err != nil {
		return nil
	}
	return readFrame(conn, 65535)
}

func frame(data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
}

func readFrame(r io.Reader, limit int) []byte {
	var size uint16
	if binary.Read(r, binary.BigEndian, &size) != nil || size < 12 || int(size) > limit {
		return nil
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil
	}
	return b
}
