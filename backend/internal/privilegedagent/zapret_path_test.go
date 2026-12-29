package privilegedagent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestZapBinding(t *testing.T) {
	b := zapBinding{Profile: "alt11", Rule: pathpolicy.Rule{ID: "selected", Priority: 1, Zone: "lan", MAC: "02:00:00:00:01:02", Source: "192.0.2.2", Destination: "198.51.100.11", Protocol: "any", Profile: "alt11"}}
	raw, _ := json.Marshal(b)
	if decoded, e := decodeBinding(strings.NewReader(string(raw))); e != nil || decoded != b {
		t.Fatal(e)
	}
	for _, s := range []string{"null", strings.Replace(string(raw), "{", `{"profile":"alt11",`, 1), strings.Replace(string(raw), "{", `{"extra":1,`, 1), strings.Repeat(" ", 4096) + string(raw)} {
		if _, e := decodeBinding(strings.NewReader(s)); e == nil {
			t.Fatal("wire accepted")
		}
	}
	for _, edit := range []func(*pathpolicy.Rule){
		func(r *pathpolicy.Rule) { r.MAC = "" },
		func(r *pathpolicy.Rule) { r.Source = "*" },
		func(r *pathpolicy.Rule) { r.Zone = "host" },
		func(r *pathpolicy.Rule) { r.Profile = "unknown" },
		func(r *pathpolicy.Rule) { r.Destination = "0.0.0.0/0" },
		func(r *pathpolicy.Rule) { r.Port = 80 },
		func(r *pathpolicy.Rule) { r.Protocol = "udp" },
		func(r *pathpolicy.Rule) { r.Destination = "::1" },
		func(r *pathpolicy.Rule) { r.ID = "injected;" },
	} {
		changed := b
		edit(&changed.Rule)
		if changed.valid() {
			t.Fatal("overbroad selection")
		}
	}
	for _, profile := range []string{"alt11", "alt11-tcp"} {
		b.Rule.Profile, b.Profile = profile, profile
		if !b.valid() {
			t.Fatal(profile)
		}
		output := b.rules(roles.LegacyB5(), 1234)
		for _, want := range []string{"iifname \"enp2s0\"", "oifname \"enp1s0\"", "ether saddr " + b.Rule.MAC, "ip saddr " + b.Rule.Source, "ip daddr " + b.Rule.Destination, "@live", "queue num 62232", "tcp dport 443", "ct original ip saddr"} {
			if !strings.Contains(output, want) {
				t.Fatal(want)
			}
		}
		if strings.Contains(output, "bypass") || strings.Contains(output, "udp dport 19302") != (profile == "alt11") {
			t.Fatal("queue scope")
		}
	}
}
