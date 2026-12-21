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
	_, err := lookup(ctx, d, address, query, dnsmessage.TypeA)
	return err
}

func lookup(ctx context.Context, d net.Dialer, address, query string, kind dnsmessage.Type) ([]string, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(query, ".") + ".")
	if err != nil {
		return nil, err
	}
	var nonce [2]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	question := dnsmessage.Question{Name: name, Type: kind, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(nonce[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	wire, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	c, err := d.DialContext(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err = c.Write(wire); err != nil {
		return nil, err
	}
	var buf [4096]byte
	n, err := c.Read(buf[:])
	if err != nil {
		return nil, err
	}
	var reply dnsmessage.Message
	if err = reply.Unpack(buf[:n]); err != nil {
		return nil, err
	}
	if reply.ID != msg.ID || !reply.Response || reply.Truncated || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Questions) != 1 || reply.Questions[0] != question {
		return nil, errors.New("invalid DNS response")
	}
	answers := []string{}
	for _, rr := range reply.Answers {
		if rr.Header.Class != dnsmessage.ClassINET || rr.Header.Type != kind || !strings.EqualFold(rr.Header.Name.String(), name.String()) {
			continue
		}
		switch entry := rr.Body.(type) {
		case *dnsmessage.AResource:
			answers = append(answers, net.IP(entry.A[:]).String())
		case *dnsmessage.AAAAResource:
			answers = append(answers, net.IP(entry.AAAA[:]).String())
		}
		if len(answers) == 8 {
			break
		}
	}
	if len(answers) == 0 {
		return nil, errors.New("missing DNS answer")
	}
	return answers, nil
}
