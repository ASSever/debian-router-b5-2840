package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/metrics"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const overviewBudget = 1200 * time.Millisecond
const overviewChartBudget = 96 << 10

// A missing result has no timestamp. A failed check is a valid observation,
// unlike a missing check, a late result or an unreachable reader.
type observation struct {
	Source string     `json:"source"`
	State  string     `json:"state"`
	At     *time.Time `json:"at,omitempty"`
	TTL    int        `json:"ttl_seconds"`
	Fresh  bool       `json:"fresh"`
}

func observed(source, state string, at, now time.Time, ttl int) observation {
	o := observation{Source: source, State: state, TTL: ttl}
	if !at.IsZero() {
		o.At = &at
		age := now.Sub(at)
		o.Fresh = age >= 0 && age <= time.Duration(ttl)*time.Second
		if !o.Fresh {
			o.State = "stale"
		}
	}
	return o
}

type portReading struct {
	Device  string `json:"device"`
	Carrier *bool  `json:"carrier"`
	Speed   *int   `json:"speed_mbps"`
}
type chartSample struct {
	At      time.Time             `json:"sampled_at"`
	Links   []metrics.TrafficRate `json:"interfaces"`
	Clients []metrics.TrafficRate `json:"clients"`
}
type overviewSnapshot struct {
	Version string                 `json:"version,omitempty"`
	At      time.Time              `json:"at"`
	Sources map[string]observation `json:"sources"`
	Ports   map[string]portReading `json:"ports"`
	WAN     *network.WanProfile    `json:"wan,omitempty"`
	Points  []metrics.Point        `json:"points"`
	Chart   []json.RawMessage      `json:"chart"`
	Limited bool                   `json:"limited"`
	Stale   bool                   `json:"stale"`
}

func (s *overviewSnapshot) metrics(points []metrics.Point) {
	if len(points) == 0 {
		s.Sources["metrics"] = observation{Source: "metrics", State: "waiting", TTL: 90}
		return
	}
	point := points[len(points)-1]
	if point.At.IsZero() {
		return
	}
	cleanLink := func(in *metrics.Link) *metrics.Link {
		if in == nil {
			return nil
		}
		out := *in
		out.Hardware = nil
		if out.Addresses == nil {
			out.Addresses = []string{}
		}
		if out.SpeedMbps != nil && *out.SpeedMbps <= 0 {
			out.SpeedMbps = nil
		}
		return &out
	}
	point.System.WAN = cleanLink(point.System.WAN)
	point.System.LAN = cleanLink(point.System.LAN)
	if point.Clients == nil {
		point.Clients = []metrics.TrafficRate{}
	}
	if point.Interfaces == nil {
		point.Interfaces = []metrics.TrafficRate{}
	}
	// Preserve the full latest point for the existing resource view. The
	// history graph only needs rates, never sixty copies of system metadata.
	s.Points = []metrics.Point{point}
	status := observed("metrics", "ok", point.At, s.At, 90)
	s.Sources["metrics"] = status
	s.Stale = !status.Fresh
	clients := status
	if !point.TrafficAvailable && clients.Fresh {
		clients.State = "unknown"
	}
	s.Sources["clients"] = clients
	services := status
	if services.Fresh {
		if len(point.System.Services) == 0 {
			services.State = "unknown"
		}
		for _, unit := range point.System.Services {
			if unit.State == "unavailable" {
				services.State = "partial"
			}
		}
	}
	s.Sources["services"] = services
	bytesLeft := overviewChartBudget
	for i := len(points) - 2; i >= 0; i-- {
		p := points[i]
		if p.Interfaces == nil {
			p.Interfaces = []metrics.TrafficRate{}
		}
		if p.Clients == nil {
			p.Clients = []metrics.TrafficRate{}
		}
		data, err := json.Marshal(chartSample{p.At, p.Interfaces, p.Clients})
		if err != nil || len(data) > bytesLeft {
			s.Limited = true
			break
		}
		bytesLeft -= len(data)
		s.Chart = append(s.Chart, data)
	}
	for i, j := 0, len(s.Chart)-1; i < j; i, j = i+1, j-1 {
		s.Chart[i], s.Chart[j] = s.Chart[j], s.Chart[i]
	}
}

func (s *overviewSnapshot) links(assign roles.Resolver, links []network.Interface) {
	for key, dev := range map[string]string{"wan": assign.WAN, "lan": assign.LAN, "management": assign.Management} {
		if !roles.ValidInterfaceName(dev) {
			continue
		}
		port := portReading{Device: dev}
		status := observation{Source: "sysfs", State: "unavailable", TTL: 60}
		for _, link := range links {
			if link.Name != dev {
				continue
			}
			port.Carrier = link.Carrier
			if link.SpeedMbps != nil && *link.SpeedMbps > 0 && link.Carrier != nil && *link.Carrier {
				port.Speed = link.SpeedMbps
			}
			state := "unknown"
			if link.Carrier != nil {
				state = "down"
				if *link.Carrier {
					state = "up"
				}
			}
			status = observed("sysfs", state, s.At, s.At, 60)
		}
		s.Ports[key] = port
		s.Sources[key+"_link"] = status
	}
}

// Only results of the configured WAN paths qualify. A local listener or a
// successful request for the dashboard must not count as an Internet check.
func (s *overviewSnapshot) probes(r *monitor.Report, assign roles.Resolver) {
	ttl := 2*r.Config.IntervalSeconds + 4*r.Config.TimeoutSeconds + 10
	if ttl <= 10 || r.Revision == "" {
		return
	}
	for _, key := range []string{"dns", "internet"} {
		var latest monitor.Sample
		enabled := false
		for _, target := range r.Config.Targets {
			var device string
			switch target.Path {
			case "wan":
				device = assign.WAN
			case "pppoe":
				device = roles.WANPPP
			case "wan-vlan":
				device = roles.WANVLAN
			default:
				continue
			}
			host := target.Address
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			address := net.ParseIP(host)
			if key == "dns" {
				if target.Kind != "dns" && address != nil {
					continue
				}
			} else if target.Kind == "dns" || address != nil && (!address.IsGlobalUnicast() || address.IsPrivate()) {
				continue
			}
			enabled = true
			for _, row := range r.History {
				if row.Revision != r.Revision || row.Target != target.Name || row.Kind != target.Kind || row.Path != target.Path ||
					device == "" || row.Device != device || !row.CheckedAt.After(latest.CheckedAt) {
					continue
				}
				latest = row
			}
		}
		at := latest.CheckedAt
		state := "unknown"
		switch {
		case !enabled:
			state = "disabled"
			at = r.At
		case at.IsZero():
			if !r.Stale && !r.Incomplete {
				s.Sources[key] = observation{Source: "monitor", State: "waiting", TTL: ttl}
			}
			continue
		case key == "dns":
			if latest.DNS == monitor.OK {
				state = "ok"
			} else if latest.DNS == "failed" {
				state = "failed"
			}
		case latest.Result == monitor.OK:
			state = "ok"
		case latest.Result == monitor.TransportFailed || latest.Result == monitor.DNSFailed:
			state = "failed"
		}
		o := observed("monitor", state, at, s.At, ttl)
		if r.Stale || r.Incomplete || r.At.IsZero() || r.At.Before(at) || !observed("monitor", "ok", r.At, s.At, ttl).Fresh {
			o.State = "stale"
			o.Fresh = false
		}
		s.Sources[key] = o
	}
}

// Use the owner's monotonic limits. Keep no addresses, history or group
// identifiers. An offline owner cannot confirm a direct or reserve path.
func reserveObservation(st *network.ReserveState, at, now time.Time) observation {
	unavailable := observation{Source: "group", State: "unavailable"}
	if st == nil || len(st.Order) != 2 || st.Order[0] <= 0 || st.Order[1] <= 0 || st.Order[0] == st.Order[1] {
		return unavailable
	}
	if st.Applied == 0 {
		return observed("group", "no_exit", at, now, 5)
	}
	if !slices.Contains(st.Order, st.Applied) || !slices.Contains(st.Live, st.Applied) || st.Decision.Selected != "s"+strconv.Itoa(st.Applied) || st.Probed <= 0 || st.Probed > st.Now {
		return unavailable
	}
	remaining := min(int64(5000), st.Decision.FreshUntil-st.Now, 15000-(st.Now-st.Probed))
	if st.Manual != 0 {
		if st.Applied != st.Manual {
			return unavailable
		}
		remaining = min(remaining, st.Until-st.Now)
	}
	if remaining < 1000 {
		return observation{Source: "group", State: "stale", At: &at}
	}
	state := "primary"
	if st.Applied != st.Order[0] {
		state = "backup"
	}
	return observed("group", state, at, now, int(remaining/1000))
}

func readReserveObservation(parent context.Context) func(*overviewSnapshot) {
	ctx, cancel := context.WithTimeout(parent, 350*time.Millisecond)
	defer cancel()
	at := time.Now().UTC()
	reply := network.SendReserve(ctx, network.ReserveRequest{Action: "read"})
	if reply.Error != "" || reply.State == nil {
		return nil
	}
	return func(s *overviewSnapshot) {
		s.Sources["reserve"] = reserveObservation(reply.State, at, s.At)
	}
}

type overviewRead func(context.Context) func(*overviewSnapshot)

// Limit outstanding work per source. A slow agent cannot queue an unlimited
// number of socket operations or keep completed sections from the browser.
func limitedOverview(read overviewRead) overviewRead {
	slots := make(chan struct{}, 2)
	return func(ctx context.Context) func(*overviewSnapshot) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			return nil
		}
		return read(ctx)
	}
}

func readOverview(ctx context.Context, version string, now func() time.Time, readers []overviewRead) overviewSnapshot {
	ctx, cancel := context.WithTimeout(ctx, overviewBudget)
	defer cancel()
	results := make(chan func(*overviewSnapshot), len(readers))
	for _, reader := range readers {
		go func() { results <- reader(ctx) }()
	}
	var completed []func(*overviewSnapshot)
wait:
	for range readers {
		select {
		case apply := <-results:
			if apply != nil {
				completed = append(completed, apply)
			}
		case <-ctx.Done():
			break wait
		}
	}
	s := overviewSnapshot{Version: version, At: now().UTC(), Sources: map[string]observation{}, Ports: map[string]portReading{}, Points: []metrics.Point{}, Chart: []json.RawMessage{}}
	for k, src := range map[string]string{"roles": "roles", "metrics": "metrics", "clients": "metrics", "services": "metrics", "wan": "profile", "dns": "monitor", "internet": "monitor", "vpn": "wireguard", "guard": "wireguard", "reserve": "group"} {
		s.Sources[k] = observation{Source: src, State: "unavailable"}
	}
	for _, apply := range completed {
		apply(&s)
	}
	return s
}

func (a *api) overview(store *metrics.Store, version string) http.Handler {
	readers := []overviewRead{
		limitedOverview(readReserveObservation),
		limitedOverview(func(ctx context.Context) func(*overviewSnapshot) {
			if store == nil || !store.Available() {
				return nil
			}
			rows, err := store.Recent(ctx, 60)
			if err != nil {
				return nil
			}
			return func(s *overviewSnapshot) { s.metrics(rows) }
		}),
		limitedOverview(func(context.Context) func(*overviewSnapshot) {
			assign, err := roles.Runtime()
			if err != nil {
				return nil
			}
			links, _ := network.ReadInterfaces()
			return func(s *overviewSnapshot) {
				s.Sources["roles"] = observed("roles", "ok", s.At, s.At, 60)
				s.links(assign, links)
			}
		}),
		limitedOverview(func(ctx context.Context) func(*overviewSnapshot) {
			response, err := privilegedagent.SendRequest(ctx, agentSocketPath(), "overview-sources")
			assign, roleErr := roles.Runtime()
			if err != nil || response.Error != "" || roleErr != nil {
				return nil
			}
			return func(s *overviewSnapshot) {
				if t := response.OverviewVPN; t != nil {
					s.Sources["vpn"] = observed("wireguard", t.State, t.At, s.At, 30)
					s.Sources["guard"] = observed("wireguard", t.Guard, t.At, s.At, 30)
				}
				if response.Monitor != nil {
					s.probes(response.Monitor, assign)
				}
				if w := response.WANProfile; w != nil && w.PhysicalDevice == assign.WAN {
					s.WAN = &network.WanProfile{Revision: w.Revision, Protocol: w.Protocol, State: w.State, PhysicalDevice: w.PhysicalDevice,
						EffectiveDevice: w.EffectiveDevice, PhysicalCarrier: w.PhysicalCarrier, IPv4: w.IPv4, IPv6: w.IPv6}
					s.Sources["wan"] = observed("profile", "ok", s.At, s.At, 60)
				}
			}
		}),
	}
	return securityHeaders(requireHTTPS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !a.authorizeAdministrator(w, r) {
			return
		}
		if r.URL.RawQuery != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		writeJSON(w, http.StatusOK, readOverview(r.Context(), version, a.now, readers))
	})))
}
