package network

import (
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

func TestFlowReserveCapabilities(t *testing.T) {
	s := flowSession{}
	s.plan.Health.Snapshot.Pair = &pathpolicy.Pair{VPN: pathpolicy.Attachment{Profile: "wg"}, Proxy: pathpolicy.Attachment{Profile: "tunnel"}}
	if err := s.reset(); err != nil || len(s.lanes) != 4 {
		t.Fatal(err)
	}
	rows := []healthResult{{Family: 4, Profile: "tunnel", Service: "dns", State: "up"}, {Family: 4, Profile: "wg", Service: "tls", State: "up"}, {Family: 6, Profile: "tunnel", Service: "echo", State: "down"}, {Family: 6, Profile: "wan", Service: "echo", State: "up"}}
	for i, l := range s.lanes {
		states := l.observations(rows, "")
		if len(states) != 2 || (states["wg"] == "up") != (i == 0) || (states["tunnel"] == "down") != (i == 3) || states["tunnel"] == "up" {
			t.Fatal(states)
		}
		if l.observations(rows, "tunnel")["wg"] != "down" || l.applied != "block" {
			t.Fatal("bypass")
		}
	}
	if s.reset() != nil || s.epoch != 2 || s.lanes[1].frame.Selected != "block" {
		t.Fatal("epoch")
	}
}

func TestFlowReserveDenies(t *testing.T) {
	for _, raw := range []string{"{}", `{"backup":"direct","capacity":8,"lifetime_seconds":40}`, `{"capacity":9,"capacity":8}`, strings.Repeat("x", 100<<10)} {
		if _, err := decodeFlow([]byte(raw)); err == nil {
			t.Fatal("accepted")
		}
	}
	p := flowPlan{Capacity: 8, Lifetime: 45}
	p.Health.Snapshot.Pair = &pathpolicy.Pair{Ingress: "clients", VPN: pathpolicy.Attachment{Profile: "wg"}, Proxy: pathpolicy.Attachment{Profile: "tunnel"}}
	p.Backup = "direct"
	if p.allowed() {
		t.Fatal("alternate direct")
	}
	rules := p.setup()
	for _, part := range []string{"size 8;", "timeout 45s", "ct state new ct mark 0", "ct id . ct mark @flow_ids", "meta l4proto @flow_live4", "flow_next4", "flow_next6", "counter drop", p.Health.Snapshot.PairWitness()} {
		if !strings.Contains(rules, part) {
			t.Fatal(part)
		}
	}
	if strings.Contains(rules, "b5pairplain") || strings.Contains(rules, "0x80000000") {
		t.Fatal("direct path")
	}
}
