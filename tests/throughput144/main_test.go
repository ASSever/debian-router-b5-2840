package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestRestrictedDestinations(t *testing.T) {
	for _, host := range []string{"example.org", "1.1.1.1", "::", "0.0.0.0", "ff02::1", "fc00::1%lo", "::ffff:127.0.0.1"} {
		if _, err := address(host); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
	for _, host := range []string{"127.0.0.1", "fd43:144::1", "198.18.1.1", "2001:db8::1"} {
		if _, err := address(host); err != nil {
			t.Fatal(err)
		}
	}
}
func TestBoundedProfiles(t *testing.T) {
	for _, p := range profiles {
		if p.Mbps > 92 || p.Mbps < 1 || p.Streams < 1 || p.Streams > 4 {
			t.Fatal(p)
		}
		if p.Payload != 0 && (p.Payload < 32 || p.Mbps*125000*int(duration/time.Second)/p.Payload >= 60000) {
			t.Fatal(p)
		}
	}
}
func TestTruncatedOrIncorrectHeader(t *testing.T) {
	for _, s := range []string{"", "B51", "X5144"} {
		if expect(bytes.NewBufferString(s), []byte(marker)) == nil {
			t.Fatal(s)
		}
	}
}
func TestDisconnectedPeer(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	b.Close()
	if _, err := stream(a, false, 1000); err != io.ErrUnexpectedEOF {
		t.Fatal(err)
	}
	if _, _, err := roundTrips(a, true, 1); err == nil {
		t.Fatal("missing echo")
	}
}
func TestParallelAccounting(t *testing.T) {
	s := sample{Bytes: 10, Seconds: 2}
	s.add(sample{Bytes: 20, Seconds: 3})
	if s.Bytes != 30 || s.Seconds != 3 {
		t.Fatal(s)
	}
}
