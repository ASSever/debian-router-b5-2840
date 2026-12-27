package configplan

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

func sampleFile(t *testing.T, name string) portable.Document {
	t.Helper()
	data, err := os.ReadFile("../portable/testdata/" + name + "-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := portable.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestComparisonOrderIntentAndID(t *testing.T) {
	base := sampleFile(t, "collections")
	next := sampleFile(t, "collections")
	check := func(actions ...string) Comparison {
		t.Helper()
		if err := next.Validate(); err != nil {
			t.Fatal(err)
		}
		result, err := Compare(base, next)
		if err != nil || len(result.Rows) != len(actions) || result.Rows == nil {
			t.Fatal(err, result)
		}
		for i, v := range result.Rows {
			if v.Number != i+1 || v.Action != actions[i] || v.Owner == "" || v.Check == "" || v.Risk == nil || v.Restart == nil || v.Requires == nil {
				t.Fatal(i, v)
			}
		}
		return result
	}
	check()
	devices := next.Sections.Devices
	slices.Reverse(devices.Items)
	check()
	rules := next.Sections.Rules
	slices.Reverse(rules.Items)
	if row := check("reorder").Rows[0]; row.Owner != "firewall" || !slices.Contains(row.Risk, "access") || !reflect.DeepEqual(row.After, []string{"a-last", "z-first"}) {
		t.Fatal(row)
	}
	devices.Items[0].Name = "Other"
	if row := check("change", "reorder").Rows[0]; row.Path != "sections.devices.items[desktop].name" || row.Before != "" || row.After != "Other" {
		t.Fatal(row)
	}
	devices.Items = []portable.Device{}
	rules.Items = rules.Items[:1]
	check()
	yes := true
	devices.Destructive = &yes
	devices.Delete = &[]string{"9007199254740993"}
	if row := check("delete").Rows[0]; row.Path != "sections.devices.items[9007199254740993]" {
		t.Fatal(row)
	}
	devices.Delete = nil
	devices.Mode = "replace"
	if check("delete", "delete").Deletions != 2 {
		t.Fatal("pruning")
	}
	next.Sections.Devices = nil
	rules.Mode = "replace"
	rules.Destructive = &yes
	check("delete")
	rules.Items[0].ID = "other"
	check("delete", "delete", "create")
	next = portable.Empty()
	check()
}

func TestComparisonRiskAndOptionalState(t *testing.T) {
	old := sampleFile(t, "full")
	next := sampleFile(t, "full")
	next.Sections.Services.SQM = nil
	next.Sections.LAN.DHCP = nil
	next.Sections.Network = nil
	slices.Reverse(next.Sections.Services.Units)
	plan, err := Compare(old, next)
	if err != nil || len(plan.Rows) != 0 {
		t.Fatal("omission", err, plan)
	}
	next.Sections.LAN.Address = "192.0.2.2/24"
	next.Sections.Services.System.Hostname = "new-b5"
	next.Sections.Services.MQTT[0].Port = 1884
	plan, err = Compare(old, next)
	if err != nil || plan.NewAddress != "192.0.2.2" || len(plan.Rows) != 3 {
		t.Fatal(err, plan)
	}
	r := plan.Rows[0]
	if r.Check != "lan_login" || !slices.Contains(r.Restart, "dnsmasq") || !slices.Contains(r.Risk, "access") || !slices.Contains(r.Risk, "new_address") {
		t.Fatal(r)
	}
	if plan.Rows[1].Path != "sections.services.mqtt[manual].port" || plan.Rows[2].Path != "sections.services.system.hostname" {
		t.Fatal("unstable order")
	}
}

func TestFileReceiptBindsIntentAndResult(t *testing.T) {
	p := New(nil)
	now := time.Unix(1780000000, 0)
	old := sampleFile(t, "collections")
	next := sampleFile(t, "collections")
	preview, err := p.PreviewFile(old, next, [32]byte{}, "session", "", now)
	if err != nil || len(preview.Rows) != 0 || preview.Mode != "preview" {
		t.Fatal("preview")
	}
	check := func(planner *Planner, at time.Time, stale bool) {
		t.Helper()
		again, err := planner.PreviewFile(old, next, [32]byte{}, "session", preview.Receipt, at)
		if stale {
			if !errors.Is(err, ErrStale) || again.Receipt == preview.Receipt || again.Receipt == "" {
				t.Fatal("stale receipt accepted")
			}
		} else if err != nil || !reflect.DeepEqual(again, preview) {
			t.Fatal("retry changed expiry")
		}
	}
	check(p, now.Add(Lifetime-time.Second), false)
	check(p, now.Add(Lifetime), true)
	check(New(nil), now, true)
	// Same zero rows, different intent.
	yes := true
	next.Sections.Devices.Mode = "replace"
	next.Sections.Devices.Destructive = &yes
	check(p, now, true)
	next = sampleFile(t, "collections")
	// Alter only a computed row, holding the test generation fixed.
	old.Sections.Devices.Items[0].Name = "different"
	check(p, now, true)
}
