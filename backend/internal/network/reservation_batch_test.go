package network

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func batchFixture(n int) ReservationBatch {
	b := ReservationBatch{Items: make([]ReservationItem, n)}
	for i := range b.Items {
		b.Items[i] = ReservationItem{MAC: fmt.Sprintf("02:AA:00:00:00:%02x", i), Address: fmt.Sprintf("192.0.2.%d", i+10)}
	}
	return b
}
func batchBase() reservationBase {
	return reservationBase{zone: "test", lan: LANConfig{Address: "192.0.2.1/24", DHCP: &LANDHCPSettings{Gateway: "192.0.2.2"}}, own: map[string]bool{"192.0.2.3": true}}
}

func TestReservationBatchBoundaries(t *testing.T) {
	base := batchBase()
	for _, n := range []int{0, 32, 127, 128, 129} {
		b := batchFixture(n)
		if n == 32 {
			b.Items[29].MAC = "00:00:00:00:00:00"
		}
		before := slices.Clone(b.Items)
		p, err := base.resolve(b)
		if err != nil || len(p.Rows) != n || p.Mode != "merge" || len(p.Revision) != 64 || !slices.Equal(before, b.Items) {
			t.Fatalf("shape %d %v", n, err)
		}
		for i, r := range p.Rows {
			want := ""
			if n == 32 && i == 29 {
				want = "invalid_mac"
			}
			if i == 128 {
				want = "reservation_limit"
			}
			if r.Error != want || r.Index != i+1 || r.Source != "items" || (want == "") != (r.Action == "add") {
				t.Fatalf("row %d/%d %+v", i, n, r)
			}
		}
		if n == 32 || n == 129 {
			if p.Valid || p.Final != nil {
				t.Fatal("partial result")
			}
		} else if !p.Valid || len(p.Final) != n || p.Final == nil {
			t.Fatalf("count %d", n)
		}
	}
}

func TestReservationBatchConflicts(t *testing.T) {
	base := batchBase()
	b := batchFixture(2)
	b.Items[0].MAC = " 02-aa-00-00-00-00 "
	b.Items[0].Address = " 192.0.2.10 "
	old, _ := base.resolve(b)
	if !old.Valid || old.Final[0].MAC != "02:aa:00:00:00:00" {
		t.Fatal("normalization")
	}
	base.entries = old.Final
	original := slices.Clone(base.entries)
	for _, tc := range []struct{ addr, code string }{
		{"192.0.2.0", "outside_or_reserved"}, {"192.0.2.255", "outside_or_reserved"}, {"198.51.100.8", "outside_or_reserved"},
		{"192.0.2.1", "router_or_gateway"}, {"192.0.2.2", "router_or_gateway"}, {"192.0.2.3", "router_or_gateway"},
		{"192.0.2.011", "invalid_ipv4"}, {"::ffff:192.0.2.1", "invalid_ipv4"}, {"192.0.2.11", "address_occupied"},
	} {
		c := batchFixture(1)
		c.Items[0].Address = tc.addr
		p, err := base.resolve(c)
		if err != nil || p.Valid || p.Rows[0].Error != tc.code || p.Final != nil {
			t.Errorf("%s %+v", tc.addr, p)
		}
	}
	for _, code := range []string{"duplicate_mac", "duplicate_ip", "address_occupied"} {
		c := batchFixture(2)
		switch code {
		case "duplicate_mac":
			c.Items[1].MAC = b.Items[0].MAC
		case "duplicate_ip":
			c.Items[1].Address = b.Items[0].Address
		default:
			c.Items[0].Address, c.Items[1].Address = c.Items[1].Address, c.Items[0].Address
		}
		p, _ := base.resolve(c)
		if p.Valid || p.Rows[0].Error != code || p.Rows[1].Error != code || p.Final != nil {
			t.Fatalf("%s %+v", code, p)
		}
	}
	base.leases = []LANDHCPLease{{MAC: "02:11:22:33:44:55", Address: "192.0.2.20"}}
	c := batchFixture(1)
	c.Items[0].Address = "192.0.2.20"
	p, _ := base.resolve(c)
	if p.Valid || p.Rows[0].Error != "lease_conflict" {
		t.Fatal(p)
	}
	if !slices.Equal(base.entries, original) {
		t.Fatal("mutated baseline")
	}
}

func TestReservationBatchModesAndTarget(t *testing.T) {
	base := batchBase()
	init, _ := base.resolve(batchFixture(2))
	base.entries = init.Final
	b := batchFixture(1)
	b.Items[0].ID = ReservationID(base.entries[0].MAC)
	p, _ := base.resolve(b)
	if !p.Valid || !reflect.DeepEqual(p.Final, init.Final) || p.Rows[0].Action != "unchanged" || p.Rows[1].Source != "existing" {
		t.Fatal(p)
	}
	b.Target = &ReservationSubnet{Address: "198.51.100.1/24", Gateway: "198.51.100.2"}
	b.Items[0].Address = "198.51.100.10"
	p, _ = base.resolve(b)
	if p.Valid || p.Rows[1].Error != "outside_or_reserved" {
		t.Fatal("retained outside target", p)
	}
	b.Mode, b.Destructive = "replace", true
	base.leases = []LANDHCPLease{{Address: base.entries[0].Address, MAC: base.entries[0].MAC}, {Address: base.entries[1].Address, MAC: base.entries[1].MAC}}
	p, _ = base.resolve(b)
	if !p.Valid || len(p.Final) != 1 || p.Rows[0].Action != "change" || p.Rows[1].Action != "delete" || p.Rows[0].Warning != "renew_lease" || p.Rows[1].Warning != "lease_retained" || len(p.Order) != 5 {
		t.Fatal(p)
	}
	b.Mode = "merge"
	b.Delete = []string{ReservationID(base.entries[1].MAC)}
	again, _ := base.resolve(b)
	if !again.Valid || !slices.Equal(p.Final, again.Final) || again.Rows[1].Source != "delete" || again.Rows[1].Index != 1 {
		t.Fatal(again)
	}
	b.Items[0].Address = b.Target.Gateway
	if p, _ := base.resolve(b); p.Valid || p.Rows[0].Error != "router_or_gateway" {
		t.Fatal(p)
	}
	b.Items[0].Address = "198.51.100.10"
	for _, id := range []string{"missing", b.Items[0].ID} {
		b.Delete = []string{id}
		if p, _ := base.resolve(b); p.Valid || p.Final != nil {
			t.Fatal(p)
		}
	}
	b.Items[0].ID = "host-022222222222"
	b.Delete = nil
	b.Destructive = false
	if p, _ := base.resolve(b); p.Valid || p.Rows[0].Error != "id_mismatch" {
		t.Fatal(p)
	}
}

func TestReservationBatchExplicitIntent(t *testing.T) {
	for _, b := range []ReservationBatch{
		{}, {Items: []ReservationItem{}, Mode: "replace"}, {Items: []ReservationItem{}, Mode: "other"},
		{Items: []ReservationItem{}, Delete: []string{"a"}}, {Items: []ReservationItem{}, Destructive: true},
		{Items: []ReservationItem{}, Mode: "replace", Destructive: true, Delete: []string{}},
		{Items: []ReservationItem{}, Target: &ReservationSubnet{Address: "192.0.2.255/24"}},
		{Items: []ReservationItem{}, Target: &ReservationSubnet{Address: "192.0.2.1/24", Gateway: "198.51.100.1"}},
		batchFixture(MaxBatchRows + 1),
	} {
		if b.CheckShape() == nil {
			t.Fatal("invalid batch shape")
		}
	}
}

func TestReservationBatchBindingAndAliases(t *testing.T) {
	base := batchBase()
	b := batchFixture(1)
	b.Items[0].ID = "printer"
	p, err := base.resolve(b)
	if err != nil || !p.Valid || p.Rows[0].InputID != "printer" || p.Rows[0].ID != "host-02aa00000000" {
		t.Fatal(p, err)
	}
	b.Items[0].Zone = "test"
	b.Items[0].ObservedAddress = "192.0.2.77"
	if p, _ := base.resolve(b); p.Valid || p.Rows[0].Error != "device_unconfirmed" {
		t.Fatal(p)
	}
	base.leases = []LANDHCPLease{{MAC: "02:aa:00:00:00:00", Address: "192.0.2.77"}}
	if p, _ := base.resolve(b); !p.Valid {
		t.Fatal(p)
	}
	base.neighbors = []LANNeighbor{{MAC: "02:aa:00:00:00:01", Address: "192.0.2.77", State: "REACHABLE"}}
	if p, _ := base.resolve(b); p.Valid {
		t.Fatal(p)
	}
	base.leases = nil
	base.neighbors[0].MAC = "02:aa:00:00:00:00"
	if p, _ := base.resolve(b); !p.Valid {
		t.Fatal(p)
	}
	b.Items[0].Zone = "other"
	if p, _ := base.resolve(b); p.Valid {
		t.Fatal(p)
	}
	b.ExpectedZone = "other"
	if _, err := base.resolve(b); err != ErrReservationChanged {
		t.Fatal(err)
	}
	b = batchFixture(2)
	b.Items[0].ID = "printer"
	b.Items[1].ID = "printer"
	if p, _ := base.resolve(b); p.Valid || p.Rows[0].Error != "duplicate_id" || p.Rows[1].Error != "duplicate_id" {
		t.Fatal(p)
	}
}

func TestReservationBatchIncompleteLeases(t *testing.T) {
	dir := t.TempDir()
	m := StaticWANManager{configPath: filepath.Join(dir, "wan")}
	if err := os.WriteFile(m.lanPath(), renderLANNetwork(defaultLAN), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.reservationPath(), []byte{}, 0644); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", `{"entries":[],"observed_at":"2026-01-01T00:00:00Z"}`, `{"entries":[],"observed_at":"2026-01-01T00:00:00Z","source_updated_at":"2026-01-01T00:00:00Z","skipped_rows":1}`} {
		read := false
		m.run = func(_ context.Context, cmd string, args ...string) (string, error) {
			if cmd == "/usr/bin/systemctl" && slices.Contains(args, "is-active") {
				return "", nil
			}
			if cmd != "/usr/bin/systemd-run" || !slices.Contains(args, "read-lan-dhcp-leases") {
				t.Fatal("unexpected operation")
			}
			read = true
			if raw == "" {
				return "", ErrLANDHCPLeasesUnavailable
			}
			return raw, nil
		}
		if _, err := m.reservationSnapshot(t.Context(), batchFixture(1)); err != ErrReservationsUnavailable || !read {
			t.Fatal("incomplete leases", err)
		}
	}
}
