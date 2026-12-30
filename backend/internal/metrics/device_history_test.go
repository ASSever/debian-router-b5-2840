package metrics

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func TestDeviceHistoryOwnershipWindow(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	base := time.Unix(20000*86400, 0).UTC()
	v4, v6 := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::1")
	snapshot := func(tick int, n uint64) *network.TrafficSnapshot {
		c := network.TrafficCount{Bytes: n}
		return &network.TrafficSnapshot{SampledAt: base.Add(time.Duration(tick) * Interval), ClientsSince: base,
			Clients:    []network.ClientTraffic{{Address: v4, Upload: c}, {Address: v6, Download: c}},
			Interfaces: []network.InterfaceTraffic{{RX: network.TrafficCount{Bytes: n * 1000}}}}
	}
	save := func(at time.Time, w window) {
		t.Helper()
		if err := s.Save(ctx, Point{At: at, history: &w}); err != nil {
			t.Fatal(err)
		}
	}
	a, b := owners{v4: "A", v6: "A"}, owners{v4: "B", v6: "B"}
	previous := snapshot(0, 0)
	old := a
	next := func(tick int, n uint64, owner owners) {
		t.Helper()
		cur := snapshot(tick, n)
		save(cur.SampledAt, difference(previous, cur, old, owner))
		previous, old = cur, owner
	}
	get := func(id string, step int64) DeviceHistory {
		t.Helper()
		h, err := s.DeviceHistory(ctx, id, previous.SampledAt, step)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	next(1, 111, a)
	next(2, 999, b)
	if h := get("B", 30); h.Total != nil {
		t.Fatal("inherited bytes", h)
	}
	next(3, 999, b)
	if h := get("B", 30); h.Total == nil || *h.Total != (Volume{}) || h.Stale {
		t.Fatal("zero measurement", h)
	}
	next(4, 1111, b)
	next(5, 1, b)
	next(6, 4, b)
	next(8, 19, b)
	next(9, 24, b)
	for _, tier := range tiers {
		if h := get("A", tier.seconds); h.Total == nil || *h.Total != (Volume{111, 111}) || !h.Stale {
			t.Fatal(h)
		}
		h := get("B", tier.seconds)
		if h.Total == nil || *h.Total != (Volume{120, 120}) || !h.Partial || !h.Split || !h.Reset || h.Stale ||
			h.From != snapshot(8, 0).SampledAt.UnixMilli() || h.Until != previous.SampledAt.UnixMilli() {
			t.Fatal(h)
		}
	}
	legacy := window{Entries: []Entry{{Source: Source{Device: "A"}, Volume: Volume{Upload: 2}}}}
	previous = snapshot(10, 30)
	save(previous.SampledAt, legacy)
	if h := get("A", 30); h.Total.Upload != 113 || h.From != 0 || !h.Partial || !h.Stale {
		t.Fatal("legacy timing invented", h)
	}
	if _, err := s.DeviceHistory(ctx, "", base, 30); !errors.Is(err, ErrRange) {
		t.Fatal(err)
	}
	if _, err := s.DeviceHistory(ctx, "B", base, 31); !errors.Is(err, ErrRange) {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE traffic_v1 SET payload='broken' WHERE step=30"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeviceHistory(ctx, "B", previous.SampledAt, 30); err == nil {
		t.Fatal("bad history reported as zero")
	}
}
