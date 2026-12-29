package pathpolicy

import (
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func reply(t *testing.T, name string, ttl uint32) DNSReply {
	t.Helper()
	n := dnsmessage.MustNewName(name + ".")
	target := dnsmessage.MustNewName("server.lab.test.")
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 123, Response: true},
		Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.CNAMEResource{CNAME: target}},
			{Header: dnsmessage.ResourceHeader{Name: target, Class: dnsmessage.ClassINET, TTL: 90}, Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, 1}}},
		},
	}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return DNSReply{alice, 98, 123, name, "A", wire}
}

func editReply(t *testing.T, r *DNSReply, edit func(*dnsmessage.Message)) {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(r.Wire); err != nil {
		t.Fatal(err)
	}
	edit(&msg)
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	r.Wire = raw
}

func domains(t *testing.T) Snapshot {
	s := grouped()
	s.Rules = s.Rules[1:2]
	s.Rules[0].Profile = "outside"
	s.Rules[0].Protocol = "any"
	s.Rules[0].Port = 0
	s.Rules[0].Destination = "*.ExAmPle.Test."
	s.DNS = &DNSContext{"managed", true, []DNSReply{reply(t, "service.example.test", 10)}, []string{s.Packet.Destination}}
	return s
}

func TestDNSBindings(t *testing.T) {
	s := domains(t)
	if d := s.Decide(); d.Path != Direct || d.Domain.Until != 108 || len(d.Domain.Chain) != 2 {
		t.Fatal(d)
	}
	if b, e := s.DomainBatch(100); e != nil || !strings.Contains(b, "198.51.100.1 timeout 7s") || strings.Contains(b, "192.0.2.11") {
		t.Fatal(b, e)
	}
	if _, e := s.SourceBatch(100); e == nil {
		t.Fatal("domain bypass")
	}
	s.Rules[0].Destination = "Пример.РФ."
	s.DNS.Replies[0] = reply(t, "xn--e1afmkfd.xn--p1ai", 200)
	if d := s.Decide(); d.Path != Direct || d.Domain.Until != 188 {
		t.Fatal(d)
	}
	r := s.Rules[0]
	r.ID, r.Priority, r.Profile, r.Destination = "alias-deny", 90, "stop", "server.lab.test"
	s.Rules = append(s.Rules, r)
	if d := s.Decide(); d.Path != Block || d.Reason != "deny" {
		t.Fatal(d)
	}
}

func TestDNSLimits(t *testing.T) {
	for _, test := range []struct {
		name, why string
		edit      func(*Snapshot)
	}{
		{"suffix boundary", "no_match", func(s *Snapshot) { s.DNS.Replies[0] = reply(t, "notexample.test", 10) }},
		{"different client", "unknown_destination", func(s *Snapshot) { s.DNS.Replies[0].Key = bob }},
		{"ttl equality", "unknown_destination", func(s *Snapshot) { s.Sources.At = 108 }},
		{"zero", "unknown_destination", func(s *Snapshot) { s.DNS.Replies[0] = reply(t, "example.test", 0) }},
		{"external", "unknown_destination", func(s *Snapshot) { s.DNS.Mode = "external" }},
		{"literal", "unknown_destination", func(s *Snapshot) { s.DNS.Mode = "literal" }},
		{"incomplete", "unknown_destination", func(s *Snapshot) { s.DNS.Complete = false }},
		{"shared", "ambiguous_destination", func(s *Snapshot) { s.DNS.Replies = append(s.DNS.Replies, reply(t, "second.test", 10)) }},
		{"same second", "dns_order", func(s *Snapshot) { s.DNS.Replies = append(s.DNS.Replies, s.DNS.Replies[0]) }},
		{"wrong ID", "invalid_dns_answer", func(s *Snapshot) { s.DNS.Replies[0].ID++ }},
		{"wrong question", "invalid_dns_answer", func(s *Snapshot) { s.DNS.Replies[0].Name = "wrong.test" }},
		{"wrong type", "invalid_dns_answer", func(s *Snapshot) { s.DNS.Replies[0].Type = "AAAA" }},
		{"future", "invalid_dns_answer", func(s *Snapshot) { s.DNS.Replies[0].Seen += 3 }},
		{"malformed", "invalid_dns_answer", func(s *Snapshot) { s.DNS.Replies[0].Wire = []byte{1, 2} }},
		{"oversize", "invalid_dns", func(s *Snapshot) { s.DNS.Replies = make([]DNSReply, 65) }},
		{"missing", "missing_dns", func(s *Snapshot) { s.DNS = nil }},
		{"truncated", "invalid_dns_answer", func(s *Snapshot) { editReply(t, &s.DNS.Replies[0], func(m *dnsmessage.Message) { m.Truncated = true }) }},
		{"loop", "invalid_dns_answer", func(s *Snapshot) {
			editReply(t, &s.DNS.Replies[0], func(m *dnsmessage.Message) { m.Answers[0].Body = &dnsmessage.CNAMEResource{CNAME: m.Questions[0].Name} })
		}},
		{"unrelated address", "unknown_destination", func(s *Snapshot) {
			editReply(t, &s.DNS.Replies[0], func(m *dnsmessage.Message) { m.Answers[1].Header.Name = dnsmessage.MustNewName("unrelated.test.") })
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := domains(t)
			test.edit(&s)
			if d := s.Decide(); d.Path != Block || d.Reason != test.why {
				t.Fatal(d)
			}
		})
	}
}

func TestTiedDNSWithdrawal(t *testing.T) {
	for _, delta := range []int64{0, -1} {
		s := domains(t)
		negative := s.DNS.Replies[0]
		negative.Seen += delta
		editReply(t, &negative, func(m *dnsmessage.Message) { m.Answers = nil; m.RCode = dnsmessage.RCodeNameError })
		s.DNS.Replies = append(s.DNS.Replies, negative)
		if d := s.Decide(); !d.Valid || d.Path != Block || d.Reason != "dns_order" {
			t.Fatal(d)
		}
		b, e := s.DomainBatch(100)
		if e != nil || !strings.Contains(b, "flush set inet b5_domains allow4") || strings.Contains(b, "timeout") {
			t.Fatal(b, e)
		}
	}
}

func TestNegativeAnswerSupersedesPositive(t *testing.T) {
	for _, rc := range []dnsmessage.RCode{dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError, dnsmessage.RCodeServerFailure} {
		s := domains(t)
		old := s.DNS.Replies[0]
		latest := old
		latest.Seen++
		editReply(t, &latest, func(m *dnsmessage.Message) { m.Answers = nil; m.RCode = rc })
		s.DNS.Replies = append(s.DNS.Replies, latest)
		fallback := s.Rules[0]
		fallback.ID, fallback.Priority, fallback.Destination = "fallback", 90, "*"
		s.Rules = append(s.Rules, fallback)
		if d := s.Decide(); d.Path != Block || d.Reason != "unknown_destination" {
			t.Fatal(d)
		}
		b, e := s.DomainBatch(100)
		if e != nil || strings.Contains(b, "timeout") {
			t.Fatal(b, e)
		}
	}
}
