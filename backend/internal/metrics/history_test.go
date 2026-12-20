package metrics

import (
	"context"
	"database/sql"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func TestDeltaIdentityAndReset(t *testing.T) {
	start := time.Unix(1700000000, 0).UTC()
	v4, v6 := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::2")
	snapshot := func(tick int, bytes uint64) *network.TrafficSnapshot {
		c := network.TrafficCount{Bytes: bytes}
		return &network.TrafficSnapshot{SampledAt: start.Add(time.Duration(tick) * Interval), ClientsSince: start,
			Interfaces: []network.InterfaceTraffic{{RX: c}, {TX: c}},
			Clients:    []network.ClientTraffic{{Address: v4, Download: c}, {Address: v6, Upload: c}},
			Prefixes:   []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/64")}}
	}
	a, b := snapshot(0, 200), snapshot(1, 500)
	ids := owners{v4: "A", v6: "A"}
	w := difference(a, b, ids, owners{v4: "B", v6: "A"})
	if w.Download != 300 || w.Upload != 300 || w.Observed != 30000 || w.Entries[0].Device != "" || w.Entries[1].Device != "A" || w.Entries[1].Segment != "2001:db8::/64" || w.Entries[1].Generation == "" {
		t.Fatal(w)
	}
	if z := difference(a, snapshot(1, 200), nil, nil); z.Unknown || z.Reset || z.Download != 0 || z.Observed == 0 {
		t.Fatal(z)
	}
	if r := difference(a, snapshot(1, 1), nil, nil); !r.Reset || r.Observed != 0 {
		t.Fatal(r)
	}
	if g := difference(a, snapshot(3, 700), nil, nil); !g.Unknown || g.Upload != 0 {
		t.Fatal(g)
	}
	b.ClientsSince = b.SampledAt
	if !difference(a, b, ids, ids).Reset {
		t.Fatal("new generation")
	}
}

func TestHistoryUpgradeAndRetention(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "metrics.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec("CREATE TABLE samples(id INTEGER PRIMARY KEY,sampled_at_ms INTEGER NOT NULL,payload TEXT NOT NULL);INSERT INTO samples VALUES(1,0,'{}');PRAGMA user_version=1")
	if err != nil {
		t.Fatal(err)
	}
	legacy.Close()
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if old, e := s.Recent(ctx, 1); e != nil || len(old) != 1 {
		t.Fatal(old, e)
	}
	s.limits, err = parseBudgets("2,2,2,2,2")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"0,1,1,1,1", "1,2", "1,1,1,1,366"} {
		if _, e := parseBudgets(bad); e == nil {
			t.Fatal(bad)
		}
	}
	start := int64(20000 * 86400)
	v := Volume{Download: 30, Upload: 20}
	w := window{Bucket: Bucket{Volume: v, Observed: 30000}, Entries: []Entry{{Source: Source{Device: "test", Generation: "1"}, Volume: v}}}
	tick := func(offset int64) error { return s.saveTick(ctx, Point{At: time.Unix(start+offset, 0), history: &w}) }
	for _, offset := range []int64{0, 30, 30, 90} {
		if e := tick(offset); e != nil {
			t.Fatal(e)
		}
	}
	for i, tier := range tiers {
		if i == 0 {
			continue
		}
		h, e := s.History(ctx, start, start+tier.seconds, tier.seconds)
		if e != nil || len(h.Totals) != 1 || h.Totals[0].Download != 90 || h.Buckets[0].Upload != 60 || h.Buckets[0].Observed != 90000 {
			t.Fatal(h, e)
		}
	}
	h, e := s.History(ctx, start, start+120, 30)
	if e != nil || !h.Buckets[0].Unknown || !h.Buckets[2].Unknown || h.Buckets[3].Download != 30 {
		t.Fatal(h, e)
	}
	for _, step := range []int64{0, 1, 30, -1} {
		if _, e := s.History(ctx, start, start+86400, step); e != ErrRange {
			t.Fatal(step, e)
		}
	}
	if err = tick(3 * 86400); err != nil {
		t.Fatal(err)
	}
	var count int
	if e = s.db.QueryRow("SELECT count(*) FROM traffic_v1").Scan(&count); e != nil || count != 5 {
		t.Fatal(count, e)
	}
	_, err = s.db.Exec("CREATE TRIGGER reject BEFORE INSERT ON traffic_v1 BEGIN SELECT RAISE(ABORT,'disk error'); END")
	if err != nil || tick(3*86400+30) == nil {
		t.Fatal("fault injection", err)
	}
	if p, e := s.Recent(ctx, 1); e != nil || p[0].At.Unix() != start+3*86400 {
		t.Fatal("partial transaction")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e = s.History(canceled, start, start+30, 30); e == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestHistoryQueryLimits(t *testing.T) {
	s, e := Open(t.Context(), filepath.Join(t.TempDir(), "history.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if _, e = s.db.Exec("INSERT INTO traffic_v1 VALUES (30,0,zeroblob(?))", maxBucketBytes+1); e != nil {
		t.Fatal(e)
	}
	if _, e = s.History(t.Context(), 0, 30, 30); e != ErrBudget {
		t.Fatal(e)
	}
	var w window
	for i := 0; i <= maxSources; i++ {
		w.mergeEntries([]Entry{{Source: Source{Address: strconv.Itoa(i)}}})
	}
	if !w.Truncated || len(w.Entries) != maxSources {
		t.Fatal("unbounded entries")
	}
}
