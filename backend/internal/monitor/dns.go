package monitor

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Send a real recursive A query even for names that appear in /etc/hosts.
func queryDNS(ctx context.Context, d net.Dialer, address, query string) error {
	name, err := dnsmessage.NewName(strings.TrimSuffix(query, ".") + ".")
	if err != nil {
		return err
	}
	var nonce [2]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(nonce[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	wire, err := msg.Pack()
	if err != nil {
		return err
	}
	c, err := d.DialContext(ctx, "udp", address)
	if err != nil {
		return err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err = c.Write(wire); err != nil {
		return err
	}
	var buf [4096]byte
	n, err := c.Read(buf[:])
	if err != nil {
		return err
	}
	var reply dnsmessage.Message
	if err = reply.Unpack(buf[:n]); err != nil {
		return err
	}
	if reply.ID != msg.ID || !reply.Response || reply.Truncated || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Questions) != 1 || reply.Questions[0] != question {
		return errors.New("invalid DNS response")
	}
	for _, rr := range reply.Answers {
		if rr.Header.Class == dnsmessage.ClassINET && rr.Header.Type == dnsmessage.TypeA && strings.EqualFold(rr.Header.Name.String(), name.String()) {
			return nil
		}
	}
	return errors.New("missing DNS answer")
}
