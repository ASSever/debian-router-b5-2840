package pathpolicy

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func sample() Snapshot {
	return Snapshot{
		Packet: Packet{"lan", "192.0.2.10", "02:00:00:00:00:01", "198.51.100.1", "tcp", 443},
		Local:  []string{"192.0.2.1"}, Forwarding: true, Routes: []Route{}, Occupied: []Resource{},
		Profiles: []Profile{{"outside", Direct, "", "", true, true}, {"peer", WireGuard, "wireguard", "", true, true}, {"preferred", "alias", "", "peer", false, false}, {"stop", Block, "", "", false, false}},
		Rules:    []Rule{{"ordinary", 40, "lan", "*", "", "*", "any", 0, "outside"}, {"private", 10, "lan", "192.0.2.0/24", "", "*", "tcp", 443, "preferred"}, {"refuse", 50, "lan", "*", "", "198.51.100.99", "any", 0, "stop"}},
		Guards:   []Guard{{"02:00:00:00:00:01", []string{"192.0.2.10"}, "peer"}},
	}
}

func TestDecisions(t *testing.T) {
	for _, tc := range []struct {
		name    string
		edit    func(*Snapshot)
		path    Kind
		reason  string
		invalid bool
	}{
		{"exact", func(s *Snapshot) {}, WireGuard, "selected", false},
		{"stable", func(s *Snapshot) { slices.Reverse(s.Rules); slices.Reverse(s.Profiles) }, WireGuard, "selected", false},
		{"priority", func(s *Snapshot) { s.Rules[0].Priority = 10 }, Block, "ambiguous_priority", true},
		{"missing", func(s *Snapshot) { s.Rules[2].Profile = "gone" }, Block, "missing_profile", true},
		{"dangling alias", func(s *Snapshot) { s.Profiles[2].Ref = "gone" }, Block, "missing_profile", true},
		{"cycle", func(s *Snapshot) { s.Profiles[2].Ref = "preferred" }, Block, "cycle", true},
		{"table", func(s *Snapshot) { s.Occupied = []Resource{{Owner: "left", Table: 45}, {Owner: "right", Table: 45}} }, Block, "table_collision", true},
		{"priority collision", func(s *Snapshot) { s.Occupied = []Resource{{Owner: "foreign", Priority: 24160}} }, Block, "priority_collision", true},
		{"probe collision", func(s *Snapshot) { s.Occupied = []Resource{{Owner: "foreign", Priority: 24161}} }, Block, "priority_collision", true},
		{"early rule", func(s *Snapshot) { s.Occupied = []Resource{{Owner: "foreign", Priority: 23}} }, Block, "priority_collision", true},
		{"legacy owner", func(s *Snapshot) { s.Occupied = []Resource{{Owner: "previous", Hook: "failover"}} }, Block, "unsupported_hook", true},
		{"mask", func(s *Snapshot) { s.Occupied = []Resource{{Owner: "foreign", Mask: 0x08000001}} }, Block, "mark_collision", true},
		{"link", func(s *Snapshot) { s.Occupied = []Resource{{Owner: "foreign", Device: "b5wgc"}} }, Block, "device_collision", true},
		{"queue", func(s *Snapshot) {
			var q uint16
			s.Occupied = []Resource{{Owner: "one", Queue: &q}, {Owner: "two", Queue: &q}}
		}, Block, "queue_collision", true},
		{"mixed", func(s *Snapshot) { s.Profiles = append(s.Profiles, Profile{"second", Proxy, "tun", "", true, true}) }, Block, "incompatible_engines", true},
		{"deny wins", func(s *Snapshot) { s.Packet.Destination = "198.51.100.99" }, Block, "deny", false},
		{"changed mac", func(s *Snapshot) { s.Packet.MAC = "02:00:00:00:00:02" }, Block, "protected_client", false},
		{"changed address", func(s *Snapshot) { s.Packet.Source = "192.0.2.11" }, Block, "protected_client", false},
		{"guard", func(s *Snapshot) { s.Packet.Protocol = "udp" }, Block, "protected_client", false},
		{"down", func(s *Snapshot) { s.Profiles[1].Ready = false }, Block, "executor_down", false},
		{"disabled", func(s *Snapshot) { s.Forwarding = false }, Block, "forwarding_off", false},
		{"local", func(s *Snapshot) { s.Packet.Destination = s.Local[0]; s.Forwarding = false }, Local, "local_delivery", false},
		{"wan", func(s *Snapshot) { s.Packet.Zone = "wan"; s.Packet.MAC = ""; s.Packet.Destination = s.Local[0] }, Block, "wan_excluded", false},
		{"malformed", func(s *Snapshot) { s.Packet.Source = "::ffff:192.0.2.10" }, Block, "invalid_packet", true},
		{"no match", func(s *Snapshot) { s.Rules = []Rule{} }, Block, "no_match", false},
		{"ipv6 guarded", func(s *Snapshot) { s.Packet.Source = "2001:db8::1"; s.Packet.Destination = "2001:db8:1::1" }, Block, "protected_client", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sample()
			tc.edit(&s)
			b, _ := json.Marshal(s)
			d, e := Simulate(bytes.NewReader(b))
			if e != nil || d.Path != tc.path || d.Reason != tc.reason || d.Valid == tc.invalid || !reflect.DeepEqual(d, s.Decide()) {
				t.Fatal(d, e)
			}
			if d.Valid && len(d.Candidates) != len(s.Rules) {
				t.Fatal(d)
			}
			for _, c := range d.Candidates {
				if c.Reason == "" {
					t.Fatal(d)
				}
			}
		})
	}
}

func TestSnapshotWire(t *testing.T) {
	raw, _ := json.Marshal(sample())
	for _, v := range []string{"{}", string(raw) + "{}", string(raw) + strings.Repeat(" ", 65536),
		strings.Replace(string(raw), "packet", "PACKET", 1),
		strings.Replace(string(raw), "\"tcp\"", "\"tcp\",\"protocol\":\"tcp\"", 1),
		strings.Replace(string(raw), "\"port\"", "\"unknown\"", 1),
		strings.Replace(string(raw), "[]", "null", 1)} {
		if _, e := Simulate(strings.NewReader(v)); e == nil {
			t.Fatal("accepted invalid snapshot")
		}
	}
}

func TestMainTable(t *testing.T) {
	s := sample()
	s.Packet.Zone = "host"
	s.Packet.MAC = ""
	s.Rules[0].Zone = "host"
	s.Plain = []string{"lan", "wifi", "wan", "b5wgc", "b5tun", "b5wgs"}
	for _, dev := range []string{"unknown", "b5wgc", "b5tun", "b5wgs"} {
		s.Routes = []Route{{"0.0.0.0/0", dev, 10}}
		if d := s.Decide(); d.Path != Block || d.Device != "" {
			t.Fatal(d)
		}
	}
	s.Routes = []Route{{"0.0.0.0/0", "wan", 100}, {"0.0.0.0/0", "wifi", 20}, {"198.51.100.0/24", "lan", 300}}
	for _, want := range []string{"lan", "wifi", "wan", ""} {
		d := s.Decide()
		if d.Device != want || (want == "") != (d.Path == Block) {
			t.Fatal(d)
		}
		if want != "" {
			s.Routes = s.Routes[:len(s.Routes)-1]
		}
	}
	s.Routes = []Route{{"0.0.0.0/0", "wan", 50}, {"0.0.0.0/0", "wifi", 50}}
	if d := s.Decide(); d.Path != Block || d.Reason != "ambiguous_route" {
		t.Fatal(d)
	}
}

func TestExplicitAndLegacy(t *testing.T) {
	s := sample()
	s.Guards = nil
	s.Profiles = []Profile{{"proxy", Proxy, "explicit", "", true, true}}
	s.Rules = []Rule{{"suffix", 1, "explicit", "*", "", "*.example.test", "any", 0, "proxy"}}
	s.Packet = Packet{"explicit", "127.0.0.1", "", "node.example.test", "tcp", 80}
	if d := s.Decide(); d.Path != Proxy {
		t.Fatal(d)
	}
	for _, dst := range []string{"noexample.test", "192.0.2.1"} {
		s.Packet.Destination = dst
		if d := s.Decide(); d.Reason != "no_match" {
			t.Fatal(d)
		}
	}
	s.Profiles[0].Engine = "legacy-tcp"
	s.Rules[0].Zone = "lan"
	s.Packet = sample().Packet
	s.Rules[0].Destination = s.Packet.Destination
	s.Rules[0].Source = s.Packet.Source
	if d := s.Decide(); d.Path != Proxy {
		t.Fatal(d)
	}
	s.Packet.Protocol = "udp"
	if d := s.Decide(); d.Reason != "unsupported_path" {
		t.Fatal(d)
	}
}

func TestTransparentGuard(t *testing.T) {
	s := sample()
	s.Guards = nil
	p := s.Packet
	s.Profiles = []Profile{{"via", Proxy, "tun", "", true, true}, {"direct", Direct, "", "", true, true}, {"queue", Assisted, "scoped", "", true, false}}
	s.Rules = []Rule{
		{"proxy", 1, "lan", p.Source, p.MAC, p.Destination, "any", 0, "via"},
		{"assist", 2, "lan", p.Source, p.MAC, "198.51.100.10", "any", 0, "queue"},
		{"general", 3, "lan", "*", "", "*", "any", 0, "direct"},
	}
	if d := s.Decide(); d.Path != Proxy {
		t.Fatal(d)
	}
	s.Packet.Destination = "198.51.100.10"
	if d := s.Decide(); d.Path != Assisted {
		t.Fatal(d)
	}
	s.Packet.Port = 80
	if d := s.Decide(); d.Path != Block || d.Reason != "unsupported_path" {
		t.Fatal(d)
	}
	s.Packet.Destination = "198.51.100.11"
	if d := s.Decide(); d.Path != Block || d.Reason != "transparent_guard" {
		t.Fatal(d)
	}
	s.Packet.MAC = "02:00:00:00:00:02"
	if d := s.Decide(); d.Path != Block || d.Reason != "client_mismatch" {
		t.Fatal(d)
	}
}
