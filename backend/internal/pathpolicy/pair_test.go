package pathpolicy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func pairCase() Snapshot {
	s := sample()
	s.Profiles[2] = Profile{"gateway", Proxy, "tun", "", true, true}
	s.Pair = &Pair{1, "clients", Attachment{"peer", strings.Repeat("a", 32), "203.0.113.1", 2, 0},
		Attachment{"gateway", strings.Repeat("b", 64), "127.0.0.1", 3, 1}, Attachment{"outside", "", "", 4, 2}}
	p := s.Packet
	s.Rules = []Rule{
		{"private", 10, "lan", p.Source, p.MAC, p.Destination, "any", 0, "peer"},
		{"second", 20, "lan", "192.0.2.11", "02:00:00:00:00:02", p.Destination, "udp", 0, "gateway"},
		{"third", 30, "lan", "192.0.2.12", "02:00:00:00:00:03", p.Destination, "any", 0, "outside"},
	}
	return s
}

func TestPairWitness(t *testing.T) {
	s := pairCase()
	id := s.PairWitness()
	b, err := s.PairBatch()
	if err != nil || !strings.Contains(b, "add chain inet b5_pair "+id+"\n") {
		t.Fatal("missing policy witness")
	}
	s.Packet.Port++
	if id != s.PairWitness() {
		t.Fatal("packet changed policy")
	}
	s.Rules[0].Priority++
	if id == s.PairWitness() {
		t.Fatal("stale policy")
	}
	s.Rules[0].Priority--
	s.Profiles[2].Ready = false
	if id == s.PairWitness() {
		t.Fatal("stale profile")
	}
}

func TestPairContract(t *testing.T) {
	s := pairCase()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeSnapshot(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if d := decoded.Decide(); d.Path != WireGuard || d.Rule != "private" {
		t.Fatal(d)
	}
	batch, e := decoded.PairBatch()
	if e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"create table inet b5_pair", "policy drop", "ct direction original", "ct direction reply", "ct state new ct mark 0", "ct mark set 0x20000000", "oif 2 oifname \"b5pairwg\"", "ct mark 0x10000000", "ct mark 0x80000000", "th dport { 53, 853 }", "comment \"second\""} {
		if !strings.Contains(batch, part) {
			t.Errorf("missing %s", part)
		}
	}
	if strings.Contains(batch, s.Pair.VPN.Revision) || strings.Contains(batch, "delete ") || strings.Count(batch, "comment \"second\"") != 1 {
		t.Fatal("unexpected projection")
	}
	s.Pair.Generation = 2
	s.Rules[0].Profile = "outside"
	blocked, e := s.PairBatch()
	if e != nil || !strings.HasPrefix(blocked, "delete chain inet b5_pair "+strings.Fields(batch)[8]+"\n") || strings.Contains(blocked, "comment \"private\"") || s.Decide().Reason != "protected_client" {
		t.Fatalf("guard or generation: %v", e)
	}
	s.Guards[0].MAC = "02:00:00:00:00:05"
	changed, _ := s.PairBatch()
	if strings.SplitN(changed, "\n", 2)[0] == strings.SplitN(blocked, "\n", 2)[0] {
		t.Fatal("changed guard inherited ownership")
	}
}

func TestPairInvalid(t *testing.T) {
	for label, edit := range map[string]func(*Snapshot){
		"old":        func(s *Snapshot) { s.Pair = nil },
		"namespace":  func(s *Snapshot) { s.Pair.Proxy.Namespace = 0 },
		"link":       func(s *Snapshot) { s.Pair.Proxy.Index = s.Pair.Plain.Index },
		"rules":      func(s *Snapshot) { s.Rules[0].Port = 443 },
		"ingress":    func(s *Snapshot) { s.Pair.Ingress = "bad;" },
		"missing":    func(s *Snapshot) { s.Pair.VPN.Profile = "absent" },
		"guard":      func(s *Snapshot) { s.Guards = []Guard{} },
		"generation": func(s *Snapshot) { s.Pair.Generation = 0 },
		"revision":   func(s *Snapshot) { s.Pair.Proxy.Revision = "not-hex" },
		"endpoint":   func(s *Snapshot) { s.Pair.VPN.Endpoint = "127.0.0.1" },
		"claim":      func(s *Snapshot) { s.Occupied = []Resource{{Owner: "foreign", Table: 24161}} },
		"alias":      func(s *Snapshot) { s.Profiles[3] = Profile{ID: "chain", Kind: "alias", Ref: "peer"} },
		"scope":      func(s *Snapshot) { s.Rules[1].Source = "*" },
		"shared":     func(s *Snapshot) { s.Rules[1].Source = s.Packet.Source },
		"family":     func(s *Snapshot) { s.Rules[1].Source = "2001:db8::7" },
		"selector":   func(s *Snapshot) { s.Rules[1].Source = "group:test" },
		"conflict":   func(s *Snapshot) { s.Pair.VPN.Profile = "gateway" },
		"extra":      func(s *Snapshot) { s.Profiles[3] = Profile{ID: "third", Kind: Assisted, Engine: "scoped"} },
	} {
		t.Run(label, func(t *testing.T) {
			s := pairCase()
			edit(&s)
			if d := s.Decide(); d.Valid || d.Path != Block {
				t.Fatal(d)
			}
			if batch, err := s.PairBatch(); err == nil || batch != "" {
				t.Fatal("unsafe batch")
			}
		})
	}
}

func TestPairExclusions(t *testing.T) {
	for reason, edit := range map[string]func(*Snapshot){
		"protected_client":   func(s *Snapshot) { s.Rules[0].Profile = "gateway" },
		"executor_down":      func(s *Snapshot) { s.Profiles[1].Ready = false },
		"transport_endpoint": func(s *Snapshot) { s.Pair.VPN.Endpoint = s.Packet.Destination },
		"local_delivery":     func(s *Snapshot) { s.Local = append(s.Local, s.Packet.Destination) },
		"forwarding_off":     func(s *Snapshot) { s.Forwarding = false },
		"deny": func(s *Snapshot) {
			r := s.Rules[0]
			r.ID, r.Priority, r.Profile = "deny", 99, "stop"
			s.Rules = append(s.Rules, r)
		},
		"family": func(s *Snapshot) {
			s.Packet.Source = "2001:db8:1::1"
			s.Packet.Destination = "2001:db8:2::1"
			s.Rules[0].Source = s.Packet.Source
			s.Rules[0].Destination = s.Packet.Destination
			s.Guards[0].Addresses = []string{s.Packet.Source}
			s.Profiles[1].IPv6 = false
		},
	} {
		t.Run(reason, func(t *testing.T) {
			s := pairCase()
			edit(&s)
			if d := s.Decide(); !d.Valid || d.Reason != reason {
				t.Fatal(d)
			}
			if batch, e := s.PairBatch(); e != nil || strings.Contains(batch, "comment \"private\"") {
				t.Fatal("exclusion missing", e)
			}
		})
	}
}
