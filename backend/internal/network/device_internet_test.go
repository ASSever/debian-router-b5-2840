package network

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDeviceInternetSchedule(t *testing.T) {
	rule := DeviceInternetRule{Zone: "lan", MAC: "02:00:00:00:00:01", Action: "block", Schedule: &InternetSchedule{Timezone: "Europe/Berlin", Days: []int{7}, Start: "02:00", End: "03:00", ClockFailure: "allow"}}
	for _, tc := range []struct {
		utc            string
		synced         bool
		action, reason string
	}{
		{"2026-03-29T00:59:00Z", true, "allow", "outside"},
		{"2026-03-29T01:00:00Z", true, "allow", "outside"},
		{"2026-10-25T00:00:00Z", true, "block", "inside"},
		{"2026-10-25T01:59:00Z", true, "block", "inside"},
		{"2026-10-25T02:00:00Z", true, "allow", "outside"},
		{"2026-10-25T00:30:00Z", false, "allow", "clock"},
		{"1970-01-01T00:00:00Z", true, "allow", "clock"},
	} {
		at, err := time.Parse(time.RFC3339, tc.utc)
		if err != nil {
			t.Fatal(err)
		}
		if got := rule.decision(at, tc.synced); got.Action != tc.action || got.Reason != tc.reason {
			t.Errorf("%s: %+v", tc.utc, got)
		}
	}
	rule.Action = "allow"
	rule.Schedule = &InternetSchedule{Timezone: "UTC", Days: []int{7}, Start: "22:00", End: "06:00", ClockFailure: "block"}
	for _, h := range []int{-1, 0, 2, 7, 8, 24} {
		at := time.Date(2026, 10, 25, 22+h, 0, 0, 0, time.UTC)
		if got := rule.decision(at, true); (got.Action == "allow") != (h >= 0 && h < 8) {
			t.Errorf("overnight %s: %+v", at, got)
		}
		if rule.decision(at, false).Action != "block" {
			t.Fatal("clock fallback")
		}
	}
}

func TestDeviceInternetValidation(t *testing.T) {
	base := DeviceInternetRule{Zone: "lan", MAC: "02:00:00:00:00:01", Action: "block"}
	s := InternetSchedule{Timezone: "UTC", Days: []int{1, 2}, Start: "09:00", End: "17:00", ClockFailure: "allow"}
	for name, change := range map[string]func(*DeviceInternetRule){
		"management":     func(r *DeviceInternetRule) { r.Zone = "management" },
		"wan":            func(r *DeviceInternetRule) { r.Zone = "wan" },
		"multicast":      func(r *DeviceInternetRule) { r.MAC = "01:00:00:00:00:01" },
		"zero":           func(r *DeviceInternetRule) { r.MAC = "00:00:00:00:00:00" },
		"injection":      func(r *DeviceInternetRule) { r.MAC += " drop" },
		"action":         func(r *DeviceInternetRule) { r.Action = "accept" },
		"bad timezone":   func(r *DeviceInternetRule) { r.Schedule.Timezone = "../UTC" },
		"unknown":        func(r *DeviceInternetRule) { r.Schedule.Timezone = "No/Such_Zone" },
		"duplicate day":  func(r *DeviceInternetRule) { r.Schedule.Days = []int{2, 2} },
		"day":            func(r *DeviceInternetRule) { r.Schedule.Days = []int{8} },
		"clock":          func(r *DeviceInternetRule) { r.Schedule.ClockFailure = "" },
		"empty window":   func(r *DeviceInternetRule) { r.Schedule.End = r.Schedule.Start },
		"invalid minute": func(r *DeviceInternetRule) { r.Schedule.End = "13:60" },
	} {
		r, copySchedule := base, s
		r.Schedule = &copySchedule
		change(&r)
		req := FirewallRules{Devices: []DeviceInternetRule{r}, Revision: strings.Repeat("a", 64)}
		if ValidateFirewallPolicyRequest(req) == nil {
			t.Errorf("API accepted %s", name)
		}
		if _, err := normalizeFirewallRules(defaultLAN, req); err == nil {
			t.Errorf("agent accepted %s", name)
		}
	}
	alt := base
	alt.MAC = "02-00-00-00-00-01"
	if _, err := normalizeDevices([]DeviceInternetRule{base, alt}, nil); err == nil {
		t.Fatal("duplicate")
	}
	alt.Zone = "vlan-10"
	if _, err := normalizeDevices([]DeviceInternetRule{alt}, policyZones(defaultLAN)); err == nil {
		t.Fatal("unconfigured zone")
	}
	if _, err := normalizeDevices([]DeviceInternetRule{base}, nil); err != nil {
		t.Fatal(err)
	}
	if ValidateFirewallPolicyRequest(FirewallRules{Devices: []DeviceInternetRule{base}}) == nil {
		t.Fatal("revision missing")
	}
	var roundTrip FirewallRules
	b, _ := json.Marshal(FirewallRules{Devices: []DeviceInternetRule{}})
	if json.Unmarshal(b, &roundTrip) != nil || roundTrip.Devices == nil {
		t.Fatal("deletion must survive RPC")
	}
}

func TestDeviceInternetForwardOnly(t *testing.T) {
	lan := testLANVLAN()
	block := DeviceInternetRule{Zone: "lan", MAC: "02:00:00:00:00:01", Action: "block"}
	allow := block
	allow.Zone = "vlan-10"
	allow.Action = "allow"
	rules, err := normalizeFirewallRules(lan, FirewallRules{Devices: []DeviceInternetRule{block, allow}})
	if err != nil {
		t.Fatal(err)
	}
	text := string(renderFirewall(lan, rules, firewallIngress{}, nil, true))
	if !strings.Contains(text, "oifname @wan_devices ct direction original jump device_internet") ||
		!strings.Contains(text, "iifname \""+lanDevice(&lan)+"\" ether saddr "+block.MAC+" counter name device_1_manual_block drop") ||
		!strings.Contains(text, "iifname \""+vlanDevice(10)+"\" ether saddr "+block.MAC+" counter name device_2_manual_allow return") ||
		strings.Count(text, "jump device_internet") != 1 ||
		strings.Index(text, "jump device_internet") < strings.Index(text, "chain forward {") {
		t.Fatal(text)
	}
	if strings.Contains(string(renderFirewall(lan, FirewallRules{}, firewallIngress{}, nil, true)), "device_internet") {
		t.Fatal("not opt-in")
	}
}

func TestDeviceInternetReadback(t *testing.T) {
	const data = `{"nftables":[{"rule":{"chain":"device_internet","expr":[
 {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lan0"}},
 {"match":{"op":"==","left":{"payload":{"protocol":"ether","field":"saddr"}},"right":"02:00:00:00:00:01"}},
 {"counter":"device_1_manual_block"},{"drop":null}]}}]}`
	zones := map[string]policyZone{"lan": {device: "lan0"}}
	rules := []DeviceInternetRule{{Zone: "lan", MAC: "02:00:00:00:00:01", Action: "block"}}
	counters := map[string]RuleCounter{"device_1_manual_block": {}}
	states, err := parseDeviceChain(data, zones, rules, counters)
	if err != nil || len(states) != 1 || states[0].Action != "block" || states[0].Reason != "manual" {
		t.Fatalf("states=%v err=%v", states, err)
	}
	for _, change := range [][2]string{{"lan0", "lan1"}, {"00:01", "00:02"}, {"drop", "return"}, {"device_1", "device_2"}, {"saddr", "daddr"}, {"==", "!="}} {
		if _, err := parseDeviceChain(strings.Replace(data, change[0], change[1], 1), zones, rules, counters); err == nil {
			t.Errorf("accepted changed %s", change[0])
		}
	}
	if _, err := parseDeviceChain(data, zones, rules, nil); err == nil {
		t.Fatal("missing counter")
	}
}
