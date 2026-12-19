package resolver

import (
	"golang.org/x/net/dns/dnsmessage"
	"testing"
)

func TestResolverProfile(t *testing.T) {
	p := Profile{Transport: "udp", Fallback: "secondary"}
	if !p.Valid("192.0.2.2", "2001:db8::1") || p.Valid("192.0.2.2", "") || p.Valid("127.0.0.1", "192.0.2.2") || p.Valid("foo", "192.0.2.2") {
		t.Fatal("numeric endpoints required")
	}
	p.Fallback = "closed"
	if p.Valid("192.0.2.1", "192.0.2.2") || !p.Valid("192.0.2.1", "") {
		t.Fatal("unexpected fallback")
	}
}

func TestResolverRejectMalformed(t *testing.T) {
	s := settings{}
	for _, in := range [][]byte{nil, make([]byte, 12), make([]byte, 4097)} {
		if b, _ := s.resolve(in); b != nil {
			t.Fatal("accepted malformed packet")
		}
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 99, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, _ := q.Pack()
	answer, path := s.resolve(b)
	var got dnsmessage.Message
	if path != "failed" || got.Unpack(answer) != nil || !got.Response || got.ID != 99 || got.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal("expected SERVFAIL")
	}
}

func TestResolverEncrypted(t *testing.T) {
	for _, proto := range []string{"dot", "doh"} {
		p := Profile{Transport: proto, Fallback: "closed", Hostname: "dns.example.test"}
		if !p.Valid("192.0.2.3", "") || p.Valid("192.0.2.3", "192.0.2.4") {
			t.Fatal("closed fallback")
		}
		p.Fallback = "secondary"
		if p.Valid("192.0.2.3", "192.0.2.4") {
			t.Fatal("implicit plaintext")
		}
		p.Fallback = "plaintext"
		if !p.Valid("192.0.2.3", "192.0.2.4") {
			t.Fatal("explicit plaintext")
		}
		for _, bad := range []string{"", "localhost", "127.0.0.1", "ex.test:443", "https://ex.test", "token@ex.test", "ex.test?q", "ex.test\n", "ex.test/"} {
			p.Hostname = bad
			if p.Valid("192.0.2.3", "192.0.2.4") {
				t.Fatal("accepted invalid authority")
			}
		}
	}
}
