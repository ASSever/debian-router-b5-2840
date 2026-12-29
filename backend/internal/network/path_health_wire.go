package network

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const healthName = "proxy.lab.test"
const healthTimeout = 900 * time.Millisecond

func (req healthRequest) measure(index int) []healthResult {
	var results []healthResult
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(req.Certificate))
	client := req.Clients[index]
	path := req.Snapshot.Pair.Exits()[index]
	for family, target := range req.Target {
		for _, service := range []string{"wan", "dns", "tls", "echo"} {
			if service == "wan" && index != 2 {
				continue
			}
			started := time.Now()
			r := healthResult{Family: 4 + 2*family, Profile: path.Profile, Revision: path.Revision, Service: service, Protocol: "udp", Started: started.UnixMilli()}
			port := uint16(9201)
			switch service {
			case "wan":
				port = 9203
			case "dns":
				port = 9202
			case "tls":
				r.Protocol = "tcp"
			}
			r.Outcome, r.Exit = healthExchange(r, client.Source[family], client.Exit[family], netip.AddrPortFrom(target, port), roots)
			r.Duration = time.Since(started).Milliseconds()
			results = append(results, r)
		}
	}
	return results
}

func healthExchange(row healthResult, source, exit netip.Addr, peer netip.AddrPort, roots *x509.CertPool) (string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	defer cancel()
	d := net.Dialer{LocalAddr: &net.UDPAddr{IP: source.AsSlice()}, Control: func(_, _ string, raw syscall.RawConn) error {
		var err error
		if e := raw.Control(func(fd uintptr) { err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "peer") }); e != nil {
			return e
		}
		return err
	}}
	if row.Protocol == "tcp" {
		d.LocalAddr = &net.TCPAddr{IP: source.AsSlice()}
	}
	conn, err := d.DialContext(ctx, row.Protocol, peer.String())
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, context.DeadlineExceeded) {
			return "connect", ""
		}
		return "local", ""
	}
	defer conn.Close()
	until, _ := ctx.Deadline()
	if conn.SetDeadline(until) != nil {
		return "local", ""
	}
	return verifyHealthWire(ctx, conn, row, peer.Addr(), exit, roots)
}

func verifyHealthWire(ctx context.Context, conn net.Conn, row healthResult, target, exit netip.Addr, roots *x509.CertPool) (string, string) {
	if row.Service == "tls" {
		c := tls.Client(conn, &tls.Config{ServerName: healthName, RootCAs: roots, MinVersion: tls.VersionTLS13})
		if err := c.HandshakeContext(ctx); err != nil {
			var invalid *tls.CertificateVerificationError
			if errors.As(err, &invalid) {
				return "certificate", ""
			}
			return "handshake", ""
		}
		conn = c
	}
	nonce := make([]byte, 24)
	rand.Read(nonce)
	if row.Service == "dns" {
		return healthDNS(conn, nonce, target, exit)
	}
	if _, err := conn.Write(nonce); err != nil {
		return "send", ""
	}
	buf := make([]byte, 128)
	var n int
	var err error
	if row.Protocol == "tcp" {
		n, err = io.ReadFull(conn, buf[:len(nonce)+17])
	} else {
		n, err = conn.Read(buf)
	}
	if err != nil {
		return "no_reply", ""
	}
	return checkHealthReply(nonce, buf[:n], exit)
}

func checkHealthReply(nonce, buf []byte, exit netip.Addr) (string, string) {
	if len(buf) != len(nonce)+17 || !bytes.Equal(nonce, buf[:len(nonce)]) {
		return "bad_reply", ""
	}
	addr, _ := netip.AddrFromSlice(buf[len(nonce) : len(nonce)+16])
	if addr.Unmap() != exit {
		return "wrong_exit", ""
	}
	if buf[len(buf)-1] != 1 {
		return "refused", exit.String()
	}
	return "ok", exit.String()
}

// A dedicated authoritative responder adds one TXT witness for the source
// it actually saw. This resolver has no fallback and never uses host DNS.
func healthDNS(conn net.Conn, nonce []byte, target, exit netip.Addr) (string, string) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(healthName + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	if target.Is6() {
		q.Type = dnsmessage.TypeAAAA
	}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(nonce)}, Questions: []dnsmessage.Question{q}}
	data, err := msg.Pack()
	if err != nil {
		return "local", ""
	}
	if _, err = conn.Write(data); err != nil {
		return "send", ""
	}
	buf := make([]byte, 513)
	n, err := conn.Read(buf)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return "dns_timeout", ""
		}
		return "dns_unreachable", ""
	}
	return checkHealthDNS(msg.ID, q, buf[:n], target, exit)
}

func checkHealthDNS(id uint16, q dnsmessage.Question, wire []byte, target, exit netip.Addr) (string, string) {
	var m dnsmessage.Message
	if len(wire) > 512 || m.Unpack(wire) != nil || !m.Response || m.ID != id || m.OpCode != 0 || !m.Authoritative || m.Truncated ||
		len(m.Questions) != 1 || m.Questions[0] != q || len(m.Authorities) != 0 || len(m.Additionals) != 1 {
		return "dns_invalid", ""
	}
	extra := m.Additionals[0]
	witness, ok := extra.Body.(*dnsmessage.TXTResource)
	if !ok || extra.Header.Class != q.Class || extra.Header.Name != q.Name || len(witness.TXT) != 1 {
		return "dns_invalid", ""
	}
	if witness.TXT[0] != exit.String() {
		return "wrong_exit", ""
	}
	if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
		return "dns_negative", exit.String()
	}
	answer := m.Answers[0]
	if answer.Header.Type != q.Type || answer.Header.Class != q.Class || answer.Header.Name != q.Name {
		return "dns_invalid", ""
	}
	var got netip.Addr
	switch rr := answer.Body.(type) {
	case *dnsmessage.AResource:
		got = netip.AddrFrom4(rr.A)
	case *dnsmessage.AAAAResource:
		got = netip.AddrFrom16(rr.AAAA)
	}
	if got != target {
		return "dns_unexpected", exit.String()
	}
	return "ok", exit.String()
}
