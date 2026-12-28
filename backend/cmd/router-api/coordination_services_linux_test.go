package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/sqm"
)

func TestStrictOfflinePatch(t *testing.T) {
	for _, bad := range []string{`{"schedule":null}`, `{"device":{}}`, `{"mqtt_interval_seconds":30,"mqtt_interval_seconds":40}`, `{"PANEL":{"idle":20,"absolute":40}}`, `{"panel":{"idle":20,"absolute":40,"password":"invalid"}}`, `{"startup":{"id":"monitor","mode":"disabled","action":"start"}}`, `{"schedule":{"hours":2,"keep":4,"mib":2,"recipient":"invalid"}}`, `{"proxy_generation":"initial"}{}`} {
		var in serviceInput
		if strictServiceJSON([]byte(bad), &in) == nil {
			t.Error("accepted invalid patch")
		}
	}
	var good serviceInput
	if strictServiceJSON([]byte(`{"schedule":{"keep":4,"mib":64,"hours":3}}`), &good) != nil || good.Schedule.Keep != 4 {
		t.Fatal("valid retention rejected")
	}
}
func TestOfflineGenerationNames(t *testing.T) {
	for _, k := range []string{"vpn", "vpn-client", "zapret", "proxy", "schedule", "unknown"} {
		for _, n := range []string{"", ".", "../initial", "/absolute", "profile.12345678/..", "generation-1/active", strings.Repeat("a", 33)} {
			if _, err := serviceTarget(k, n); err == nil {
				t.Error(k, "bad generation")
			}
		}
	}
}
func TestServiceImageOrdering(t *testing.T) {
	c := serviceCoordinator()
	seq := c.prefix(1)
	if seq == foundationCoordinator().prefix(1) || seq == (rehearsal{trial: newTrialSystem()}).prefix(1) {
		t.Fatal("overlapping prefixes")
	}
	s := serviceImage{Sequence: seq, Parts: []servicePart{{Kind: "devices", After: serviceValue{Exists: true}}, {Kind: "schedule", After: serviceValue{Exists: true}}}}
	if !s.valid(seq) || s.valid(c.prefix(2)) {
		t.Fatal("sequence")
	}
	s.Parts[0], s.Parts[1] = s.Parts[1], s.Parts[0]
	if s.valid(seq) {
		t.Fatal("unsafe undo order")
	}
	s.Parts[0] = s.Parts[1]
	if s.valid(seq) {
		t.Fatal("duplicate owner")
	}
	s.Parts[0].Kind = "../devices"
	if s.valid(seq) {
		t.Fatal("unknown owner")
	}
}
func TestPresetIsSeparateFromRuntime(t *testing.T) {
	p := sqm.Profile{Mode: "cake", Down: 5000, Up: 2500}
	raw, _ := json.Marshal(p)
	if _, err := sqm.ParsePreset(raw); err != nil || fileClass("reference/sqm-preset.json") != "sqm" {
		t.Fatal("preset missing from coverage")
	}
	for _, bad := range []string{`{}`, `{"mode":"cake","up_kbit":8,"down_kbit":8}`, strings.Replace(string(raw), "{", `{"token":"live",`, 1)} {
		if _, err := sqm.ParsePreset([]byte(bad)); err == nil {
			t.Fatal("bad preset")
		}
	}
}

func TestServiceUnitLimits(t *testing.T) {
	j := coordJournal{Services: true, ID: strings.Repeat("a", 32), Window: &trialWindow{DeadlineUS: 1}}
	unit, _ := trialUnitText(j)
	for _, want := range []string{"config-rehearsal services recover " + j.ID, "RestrictAddressFamilies=AF_UNIX\n", "ProtectSystem=strict", "Restart=on-failure", "Before=debian-router-agent.service debian-router-api.service"} {
		if !strings.Contains(unit, want) {
			t.Fatal("service recovery unit", want)
		}
	}
	if strings.Contains(unit, "CAP_NET_ADMIN") || strings.Contains(unit, "/etc/systemd/network") {
		t.Fatal("network authority")
	}
	if _, err := planServices(context.Background(), serviceInput{}, ""); err == nil {
		t.Fatal("empty patch")
	}
}
