package resolver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func ProbeName(name string) bool {
	return validHostname(name) && !within(name, "home.arpa") && !within(name, "local")
}

// Probe asks the local validating listener. Only a DNSSEC-specific extended
// error counts as bogus. A timeout or ordinary SERVFAIL proves nothing.
func Probe(ctx context.Context, address, name string) string {
	ip := net.ParseIP(address)
	if ip == nil || !ProbeName(name) {
		return "unknown"
	}
	question, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return "unknown"
	}
	var hdr dnsmessage.ResourceHeader
	if hdr.SetEDNS0(1232, 0, true) != nil {
		return "unknown"
	}
	var id [2]byte
	rand.Read(id[:])
	q := dnsmessage.Message{
		Header:      dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true, AuthenticData: true},
		Questions:   []dnsmessage.Question{{Name: question, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: hdr, Body: &dnsmessage.OPTResource{}}},
	}
	packet, err := q.Pack()
	if err != nil {
		return "unknown"
	}
	// Bind both ends to the router's own LAN IPv4 address. A missing
	// address fails locally. No alternate DNS server participates.
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}}
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(address, "53"))
	if err != nil {
		return "unknown"
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	var answer dnsmessage.Message
	if answer.Unpack(stream(conn, packet)) != nil || answer.ID != q.ID || !answer.Response || answer.Truncated || len(answer.Questions) != 1 || answer.Questions[0] != q.Questions[0] {
		return "unknown"
	}
	if answer.RCode == dnsmessage.RCodeServerFailure {
		for _, r := range answer.Additionals {
			if opt, ok := r.Body.(*dnsmessage.OPTResource); ok {
				for _, o := range opt.Options {
					if o.Code == 15 && len(o.Data) >= 2 {
						switch binary.BigEndian.Uint16(o.Data) {
						case 6, 7, 8, 9, 10, 11, 12:
							return "bogus"
						}
					}
				}
			}
		}
	}
	if answer.RCode == dnsmessage.RCodeSuccess && len(answer.Answers) > 0 {
		if answer.AuthenticData {
			return "validated"
		}
		return "insecure"
	}
	return "unknown"
}
