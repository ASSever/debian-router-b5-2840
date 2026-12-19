package network

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
	"golang.org/x/sys/unix"
)

// SO_BINDTODEVICE prevents a failed marked route from probing management.
// Verify TLS against the system trust store and a fresh UDP echo on the
// actual target. No resolver, subscription or externally supplied URL.
func (p tunPlan) probe(ctx context.Context, k pathpolicy.Kind, name string) bool {
	device, mark := p.wan, 0
	switch k {
	case pathpolicy.Proxy:
		device, mark = tunDevice, 0x10000000
	case pathpolicy.Assisted:
		owner, err := queueOwner()
		if err != nil || !ownsQueue(owner) {
			return false
		}
		mark = 0x02000000
	case pathpolicy.Direct:
	default:
		return false
	}
	d := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var e error
		if err := raw.Control(func(fd uintptr) {
			e = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device)
			if e == nil && mark != 0 {
				e = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
			}
		}); err != nil {
			return err
		}
		return e
	}}
	addr := p.Policy.Paths.Zapret.String()
	tcp, err := d.DialContext(ctx, "tcp4", addr+":443")
	if err != nil {
		return false
	}
	defer tcp.Close()
	deadline, _ := ctx.Deadline()
	if tcp.SetDeadline(deadline) != nil {
		return false
	}
	client := tls.Client(tcp, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12})
	if client.HandshakeContext(ctx) != nil {
		return false
	}
	udp, err := d.DialContext(ctx, "udp4", addr+":19302")
	if err != nil {
		return false
	}
	defer udp.Close()
	nonce := make([]byte, 24)
	reply := make([]byte, 25)
	if _, err = rand.Read(nonce); err != nil || udp.SetDeadline(deadline) != nil {
		return false
	}
	if _, err = udp.Write(nonce); err != nil {
		return false
	}
	n, err := udp.Read(reply)
	return err == nil && bytes.Equal(nonce, reply[:n])
}

func (p tunPlan) sample(ctx context.Context, c pathpolicy.Recovery) pathpolicy.Sample {
	// A single round in flight, at most three workers and one slot per result.
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	type result struct {
		k  pathpolicy.Kind
		ok bool
	}
	results := make(chan result, len(c.Order))
	for _, k := range c.Order {
		go func() { results <- result{k, p.probe(ctx, k, c.ServerName)} }()
	}
	health := pathpolicy.Sample{}
	for range c.Order {
		r := <-results
		health[r.k] = r.ok
	}
	return health
}
