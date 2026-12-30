package main

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func TestDeviceDetail(t *testing.T) {
	db, _ := newAdministratorDB(t)
	base := time.Unix(1800000000, 0)
	now := base
	a := api{devices: devices.New(db), now: func() time.Time { return now }}
	one := devices.Key{Zone: "lan", MAC: "02:00:00:00:00:11"}
	two := devices.Key{Zone: "lan", MAC: "06:00:00:00:00:12"}
	other := devices.Key{Zone: "lan2", MAC: one.MAC}
	ip := "192.0.2.10"
	observe := func(key devices.Key, n uint64, conflict bool) {
		t.Helper()
		s := devices.Sources{Zone: key.Zone, Leases: &network.LANDHCPLeases{Entries: []network.LANDHCPLease{{MAC: key.MAC, Address: ip, Hostname: "same"}}},
			Neighbors:    &network.LANNeighbors{Interface: key.Zone, Entries: []network.LANNeighbor{{MAC: key.MAC, Address: ip, State: "REACHABLE", IFIndex: 2}, {MAC: key.MAC, Address: "2001:db8::1", State: "REACHABLE", IFIndex: 2}}},
			Reservations: &network.DHCPReservations{},
			Traffic:      &network.DeviceTraffic{IFIndex: 2, Since: base, Clients: []network.ClientTraffic{{Address: netip.MustParseAddr(ip), Upload: network.TrafficCount{Bytes: n}}}}}
		if conflict {
			s.Reservations.Entries = []network.DHCPReservation{{MAC: one.MAC, Address: ip}}
		}
		now = now.Add(30 * time.Second)
		if err := a.devices.Observe(t.Context(), s, now); err != nil {
			t.Fatal(err)
		}
	}
	get := func(key devices.Key) deviceDetail {
		t.Helper()
		w := httptest.NewRecorder()
		a.readDeviceDetail(w, httptest.NewRequest("GET", "/?id="+key.ID()+"&step=30", nil))
		var d deviceDetail
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil || d.Device.Key != key || d.Device.ID != key.ID() || d.History != nil || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(w.Code, d)
		}
		return d
	}
	observe(one, 100, false)
	observe(one, 170, false)
	d := get(one)
	if len(d.Device.Addresses) != 2 {
		t.Fatal(d)
	}
	if rate := d.Device.Addresses[0].Traffic; rate == nil || rate.Until-rate.From != 30000 || rate.Upload.Bytes != 70 || d.Device.Addresses[1].Traffic != nil {
		t.Fatal(d)
	}
	now = now.Add(time.Minute + time.Second)
	if d = get(one); !d.Stale || d.Device.Addresses[0].Traffic != nil {
		t.Fatal("stale", d)
	}
	observe(one, 200, false)
	if get(one).Device.Addresses[0].Traffic != nil {
		t.Fatal("gap")
	}
	observe(two, 300, false)
	if get(two).Device.Addresses[0].Traffic != nil || len(get(one).Device.Addresses) != 0 {
		t.Fatal("MAC change")
	}
	observe(two, 2, false)
	if !get(two).Device.Addresses[0].Reset {
		t.Fatal("counter reset")
	}
	observe(two, 4, true)
	if addr := get(two).Device.Addresses[0]; addr.Traffic != nil || len(addr.ConflictSources) != 3 {
		t.Fatal(addr)
	}
	observe(other, 900, false)
	if get(other).Device.Addresses[0].Traffic != nil || len(get(one).Device.Addresses) != 0 {
		t.Fatal("zone")
	}
	for _, raw := range []string{"", "id=not-an-id&step=30", "id=" + one.ID() + "&step=1", "id=" + one.ID() + "&step=30&step=30", "id=" + one.ID() + "&step=30&mac=any"} {
		if _, _, ok := detailQuery(raw); ok {
			t.Fatal(raw)
		}
	}
}
