package pathpolicy

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const (
	alice = "blue/02:00:00:00:00:01"
	bob   = "blue/02:00:00:00:00:02"
)

func grouped() Snapshot {
	s := sample()
	s.Guards = []Guard{}
	s.Rules[1].Source = "group:kids"
	s.Sources = &SourceMap{7, "blue", 100, true,
		[]SourceGroup{{"kids", "Дети", []string{alice, bob}}},
		[]Observation{{alice, "192.0.2.10", "dhcp", 95, 200}, {bob, "192.0.2.11", "reserved-dhcp", 90, 110}, {alice, "2001:db8::1", "ndp", 90, 250}}}
	return s
}

func TestSourceSelection(t *testing.T) {
	s := grouped()
	before, _ := json.Marshal(s)
	d, err := Simulate(bytes.NewReader(before))
	after, _ := json.Marshal(s)
	if err != nil || !bytes.Equal(before, after) || d.Path != WireGuard || d.Source.Binding.Until != 155 ||
		!slices.Equal(d.Source.Groups[0].Active, []string{alice, bob}) || !slices.Equal(d.Source.Matches, []string{"private", "ordinary"}) {
		t.Fatal(err, d)
	}
	s.Sources.Groups[0].Name = "Renamed"
	s.Sources.Observations[0].IP = "192.0.2.12"
	s.Sources.Generation++
	if d := s.Decide(); d.Path != Block || d.Reason != "unknown_source" {
		t.Fatal(d)
	}
	s.Packet.Source = "192.0.2.12"
	if d := s.Decide(); d.Path != WireGuard || d.Source.Generation != 8 {
		t.Fatal(d)
	}
	s.Rules[0].Source = "device:" + alice
	s.Rules[0].Priority = 1
	if d := s.Decide(); d.Path != Direct || !slices.Equal(d.Source.Matches, []string{"ordinary", "private"}) {
		t.Fatal(d)
	}
	s.Guards = []Guard{{s.Packet.MAC, []string{s.Packet.Source}, "peer"}}
	if d := s.Decide(); d.Path != Block || d.Reason != "protected_client" {
		t.Fatal(d)
	}
	s.Guards = []Guard{}
	s.Sources.Groups[0].Members = []string{alice}
	s.Packet.Source, s.Packet.MAC = "192.0.2.11", "02:00:00:00:00:02"
	if d := s.Decide(); d.Path != Block || d.Reason != "no_match" {
		t.Fatal(d)
	}
	s.Sources.Ingress = "red"
	s.Sources.Observations[1].Key = "red/" + s.Packet.MAC
	if d := s.Decide(); d.Path != Block || d.Source.State != "observed" || len(d.Source.Groups[0].Active) != 0 {
		t.Fatal(d)
	}
}

func TestSourceRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, why string
		edit      func(*Snapshot)
	}{
		{"missing", "invalid_selector", func(s *Snapshot) { s.Sources = nil }},
		{"reference", "missing_group", func(s *Snapshot) { s.Rules[1].Source = "group:other" }},
		{"identity", "invalid_selector", func(s *Snapshot) { s.Rules[1].Source = "device:" + s.Packet.MAC }},
		{"legacy", "invalid_selector", func(s *Snapshot) { s.Rules[1].MAC = s.Packet.MAC }},
		{"unavailable", "sources_unavailable", func(s *Snapshot) { s.Sources.Complete = false }},
		{"stale", "unknown_source", func(s *Snapshot) { s.Sources.At = 155 }},
		{"expired", "unknown_source", func(s *Snapshot) { s.Sources.Observations[0].Until = 100 }},
		{"reused", "source_mismatch", func(s *Snapshot) { s.Sources.Observations[0].Key = bob }},
		{"same IP", "source_conflict", func(s *Snapshot) { s.Sources.Observations[1].IP = s.Packet.Source }},
		{"future", "invalid_observation", func(s *Snapshot) { s.Sources.Observations[0].Seen = 101 }},
		{"reservation only", "invalid_observation", func(s *Snapshot) { s.Sources.Observations[0].Origin = "reservation" }},
		{"v6 origin", "invalid_observation", func(s *Snapshot) { s.Sources.Observations[2].Origin = "arp" }},
		{"duplicate", "invalid_member", func(s *Snapshot) { s.Sources.Groups[0].Members[1] = alice }},
		{"bad id", "invalid_group", func(s *Snapshot) { s.Sources.Groups[0].ID = "" }},
		{"duplicate group", "invalid_group", func(s *Snapshot) { s.Sources.Groups = append(s.Sources.Groups, s.Sources.Groups[0]) }},
		{"bad zone", "invalid_sources", func(s *Snapshot) { s.Sources.Ingress = "bad\";" }},
		{"truncated", "invalid_sources", func(s *Snapshot) { s.Sources.Observations = nil }},
		{"limit", "source_limit", func(s *Snapshot) { s.Sources.Observations = make([]Observation, 257) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := grouped()
			tc.edit(&s)
			if d := s.Decide(); d.Path != Block || d.Reason != tc.why {
				t.Fatal(d)
			}
		})
	}
}

func TestSourceBatch(t *testing.T) {
	s := grouped()
	if b, e := s.SourceBatch(100); b != "" || e == nil {
		t.Fatal("unrepresentable rules")
	}
	s.Rules = s.Rules[:1]
	s.Rules[0].Source = "group:kids"
	b, e := s.SourceBatch(101)
	if e != nil || strings.Count(b, "add element inet b5_sources allow") != 3 || !strings.Contains(b, "timeout 8s") || !strings.Contains(b, "allow6 { \"blue\" . 02:00:00:00:00:01 . 2001:db8::1 ") {
		t.Fatal(b, e)
	}
	if _, e = s.SourceBatch(106); e == nil {
		t.Fatal("stale generation")
	}
	s.Sources.Complete = false
	b, e = s.SourceBatch(100)
	if e != nil || strings.Count(b, "flush set") != 2 || !strings.Contains(b, "delete element inet b5_sources generation { 6 }") || strings.Contains(b, "timeout") {
		t.Fatal(b, e)
	}
}
