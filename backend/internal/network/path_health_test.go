package network

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestHealthScopedEvidence(t *testing.T) {
	var rows []healthResult
	for i, test := range []struct {
		family                          int
		service, protocol, result, want string
	}{
		{4, "echo", "udp", "ok", "up"},
		{4, "echo", "udp", "no_reply", "down"},
		{4, "echo", "udp", "wrong_exit", "unknown"},
		{4, "echo", "udp", "local", "unknown"},
		{6, "echo", "udp", "no_reply", "unknown"},
		{6, "echo", "udp", "no_reply", "unknown"},
		{4, "tls", "tcp", "certificate", "unknown"},
		{4, "dns", "udp", "dns_negative", "unknown"},
		{6, "tls", "tcp", "ok", "up"},
		{6, "tls", "tcp", "certificate", "down"},
		{4, "wan", "udp", "ok", "up"},
	} {
		rows = append(rows, healthResult{Family: test.family, Service: test.service, Protocol: test.protocol, Outcome: test.result})
		assessHealth(rows)
		if rows[i].State != test.want {
			t.Fatal(i, rows[i])
		}
	}
}

func TestHealthExpiryAndGeneration(t *testing.T) {
	now := time.Now()
	deadline := now.Add(healthTTL)
	for _, tc := range []struct {
		same    bool
		age     time.Duration
		expires int64
		want    string
	}{
		{true, time.Second, deadline.UnixMilli(), "complete"},
		{false, 0, deadline.UnixMilli(), "discarded"},
		{true, healthTTL, deadline.UnixMilli() + 1, "discarded"},
		{true, 0, now.UnixMilli(), "discarded"},
	} {
		r := healthRound{State: "unknown", Expires: tc.expires}
		r.finish([]healthResult{{Outcome: "ok"}}, tc.same, now.Add(tc.age), deadline)
		if r.State != tc.want || (r.Results == nil) != (tc.want == "discarded") {
			t.Fatal(r)
		}
	}
}

func TestHealthBoundedPlan(t *testing.T) {
	for _, input := range []string{"{}", `{"target":[],"target":[]}`, strings.Repeat(" ", 80<<10) + "{}"} {
		if _, err := decodeHealth(strings.NewReader(input)); err == nil {
			t.Fatal("unbounded input")
		}
	}
	for _, raw := range []string{"127.0.0.1", "::1", "169.254.1.1", "::ffff:198.51.100.108", "2001:db8::1%lo", "192.0.2.1"} {
		for i := range 2 {
			if healthTarget(netip.MustParseAddr(raw), i) {
				t.Fatal(raw)
			}
		}
	}
	if !healthTarget(netip.MustParseAddr("198.51.100.108"), 0) || !healthTarget(netip.MustParseAddr("2001:db8::1"), 1) {
		t.Fatal("controlled targets rejected")
	}
}

func TestHealthProofOfExit(t *testing.T) {
	for _, addr := range []string{"198.18.11.1", "2001:db8:31::1"} {
		exit := netip.MustParseAddr(addr)
		raw := exit.As16()
		nonce := bytes.Repeat([]byte{7}, 24)
		msg := append(bytes.Clone(nonce), raw[:]...)
		msg = append(msg, 1)
		for _, test := range []struct {
			reply []byte
			want  string
		}{
			{msg, "ok"}, {msg[1:], "bad_reply"}, {append(bytes.Clone(msg), 0), "bad_reply"},
			{append(bytes.Clone(msg[:40]), 0), "refused"}, {make([]byte, len(msg)), "bad_reply"},
		} {
			if result, _ := checkHealthReply(nonce, test.reply, exit); result != test.want {
				t.Fatal(result)
			}
		}
		if result, seen := checkHealthReply(nonce, msg, netip.MustParseAddr("198.18.12.1")); result != "wrong_exit" || seen != "" {
			t.Fatal("unexpected witness accepted")
		}
	}
}

func TestHealthDNSWitness(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(healthName + "."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}
	target, exit := netip.MustParseAddr("198.51.100.108"), netip.MustParseAddr("198.18.12.1")
	h := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 99, Response: true, Authoritative: true}, Questions: []dnsmessage.Question{q},
		Answers:     []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AResource{A: target.As4()}}},
		Additionals: []dnsmessage.Resource{{Header: h, Body: &dnsmessage.TXTResource{TXT: []string{exit.String()}}}},
	}
	check := func(want string) {
		t.Helper()
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if result, _ := checkHealthDNS(99, q, b, target, exit); result != want {
			t.Fatal(result, want)
		}
	}
	check("ok")
	m.ID++
	check("dns_invalid")
	m.ID--
	m.Truncated = true
	check("dns_invalid")
	m.Truncated = false
	m.Answers[0].Body = &dnsmessage.AResource{}
	check("dns_unexpected")
	m.Answers = nil
	check("dns_negative")
	m.Additionals = nil
	check("dns_invalid")
}
