package main

import (
	"context"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/metrics"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestOverviewSourcesFailIndependently(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	slow := make(chan struct{})
	defer close(slow)
	now := time.Now()
	s := readOverview(ctx, "test", time.Now, []overviewRead{
		func(context.Context) func(*overviewSnapshot) {
			<-slow
			return func(*overviewSnapshot) { t.Error("applied late result") }
		},
		func(context.Context) func(*overviewSnapshot) { return nil },
		func(context.Context) func(*overviewSnapshot) {
			return func(s *overviewSnapshot) {
				s.metrics([]metrics.Point{{At: now.Add(-time.Hour)}})
			}
		},
	})
	if time.Since(now) > time.Second || !s.Stale || s.Sources["metrics"].State != "stale" || s.Sources["dns"].State != "unavailable" || s.WAN != nil {
		t.Fatal("unrelated source blocked or invented")
	}
}

func TestOverviewWANIsNotDNS(t *testing.T) {
	now := time.Now().UTC()
	s := readOverview(context.Background(), "test", func() time.Time { return now }, nil)
	up, zero := true, 0
	a := roles.LegacyB5()
	s.links(a, []network.Interface{{Name: a.WAN, Carrier: &up, SpeedMbps: &zero}})
	target := monitor.Target{Name: "remote", Kind: "tcp", Path: "wan", Address: "example.test:443"}
	r := monitor.Report{At: now, Revision: "current", Config: monitor.Config{Targets: []monitor.Target{target}, IntervalSeconds: 30, TimeoutSeconds: 3}}
	s.probes(&r, a)
	if s.Sources["dns"].State != "waiting" || s.Sources["lan_link"].State != "unavailable" {
		t.Fatal("missing probe or port")
	}
	sample := monitor.Sample{Target: target.Name, CheckedAt: now.Add(-time.Second), Result: monitor.DNSFailed, DNS: "failed", Details: monitor.Details{Path: "wan", Kind: "tcp", Device: a.WAN, Revision: r.Revision}}
	old := sample
	old.Revision = "old"
	old.DNS = monitor.OK
	old.CheckedAt = now
	other := old
	other.Revision = r.Revision
	other.Device = a.LAN
	r.History = []monitor.Sample{old, other, sample}
	s.probes(&r, a)
	if s.Ports["wan"].Speed != nil || s.Sources["wan_link"].State != "up" || s.Sources["dns"].State != "failed" || !s.Sources["dns"].Fresh {
		t.Fatal("link obscured error or zero speed shown")
	}
	r.History[2].DNS = monitor.OK
	r.History[2].Result = monitor.TransportFailed
	s.probes(&r, a)
	if s.Sources["dns"].State != "ok" || s.Sources["internet"].State != "failed" {
		t.Fatal("DNS and transport conflated")
	}
	for _, at := range []time.Time{now.Add(time.Hour), now.Add(-time.Hour)} {
		r.History[2].CheckedAt = at
		s.probes(&r, a)
		if s.Sources["dns"].State != "stale" || s.Sources["dns"].Fresh {
			t.Fatal("invalid freshness")
		}
	}
	r.Config.Targets[0].Path = "local"
	s.probes(&r, a)
	if s.Sources["dns"].State != "disabled" || s.Sources["internet"].State != "disabled" {
		t.Fatal("local listener counted")
	}
}

func TestOverviewChartLimits(t *testing.T) {
	s := readOverview(context.Background(), "test", time.Now, nil)
	now := s.At
	data := []metrics.Point{{At: now.Add(-2 * time.Minute), Clients: make([]metrics.TrafficRate, 4000)}, {At: now.Add(-time.Minute)}, {At: now, TrafficAvailable: true}}
	s.metrics(data)
	if len(s.Points) != 1 || len(s.Chart) != 1 || !s.Limited || s.Stale || s.Sources["clients"].State != "ok" || s.Sources["services"].State != "unknown" {
		t.Fatal("chart budget, missing services or valid empty counters")
	}
}
