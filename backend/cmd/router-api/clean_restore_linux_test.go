package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestCleanRestoreApproval(t *testing.T) {
	in := cleanRestore{digest: strings.Repeat("a", 64), choice: network.RoleBinding{WANDeviceID: "first", LANDeviceID: "second"}, refs: "fixture"}
	base := configurationBase{}
	in.token = in.approval(base, 200)
	if expires, ok := in.deadline(80, base); !ok || expires != 200 {
		t.Fatal("valid token")
	}
	for _, now := range []int64{79, 200, 201} {
		if _, ok := in.deadline(now, base); ok {
			t.Fatal("deadline")
		}
	}
	changed := base
	changed.generation[1] = 7
	if _, ok := in.deadline(100, changed); ok {
		t.Fatal("stale target")
	}
	for _, edit := range []func(*cleanRestore){
		func(c *cleanRestore) { c.digest = strings.Repeat("b", 64) },
		func(c *cleanRestore) { c.choice.LANDeviceID = "other" },
		func(c *cleanRestore) { c.refs = "other" },
		func(c *cleanRestore) { c.token = "200.00" },
	} {
		other := in
		edit(&other)
		if _, ok := other.deadline(100, base); ok {
			t.Fatal("approval not bound")
		}
	}
}

func TestCleanRetainedDevice(t *testing.T) {
	base := portable.Document{}
	base.Sections.Devices = &portable.Collection[portable.Device]{Mode: "merge", Items: []portable.Device{{ID: "retained"}}}
	source := base
	source.Sections.Devices = &portable.Collection[portable.Device]{Mode: "merge", Items: []portable.Device{}}
	if cleanCompatible(base, source) {
		t.Fatal("unmentioned target device")
	}
}

func TestCleanDependencyMapping(t *testing.T) {
	old := roles.LegacyB5()
	next := old
	next.WAN, next.LAN = old.LAN, old.WAN
	names, _ := json.Marshal(old)
	p := ddns.Profile{ID: "first", Device: old.WAN, Provider: "dual", Type: "AAAA", Config: ddns.Config{Endpoint: "https://dns.example.test/nic/update", Interface: old.WAN, Record: "host.example.test", IntervalSeconds: 60}}
	for _, mode := range []string{"disabled", "enabled", "unknown"} {
		q := p
		if mode == "enabled" {
			q.Enabled = true
		}
		if mode == "unknown" {
			q.Device = "external"
		}
		ref, _ := json.Marshal(struct {
			Revision string
			Profiles []ddns.Profile
		}{strings.Repeat("a", 32), []ddns.Profile{q}})
		in := cleanRestore{}
		in.source.archive.resources = map[string][]byte{"reference/roles.json": names, "reference/ddns.json": ref}
		base := portable.Document{}
		base.Sections.Services = &portable.Services{}
		missing := in.checkDependencies(base, next, map[string]string{"disabled-ddns": "reenter"}, []string{"reenter.disabled-ddns"})
		if mode == "disabled" {
			if len(missing) != 0 || !in.addDDNS || len(in.profiles) != 1 || in.profiles[0].Device != next.WAN || in.profiles[0].Interface != next.WAN {
				t.Fatal("role reference not remapped")
			}
		} else if in.addDDNS || len(missing) == 0 {
			t.Fatal("invalid activation or mapping")
		}
	}
}
