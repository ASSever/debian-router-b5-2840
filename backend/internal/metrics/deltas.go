package metrics

import (
	"context"
	"net/netip"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

type owners map[netip.Addr]string

func identify(ctx context.Context, socket string, cur *network.TrafficSnapshot) owners {
	if cur == nil || len(cur.Clients) == 0 {
		return nil
	}
	read := func(op string) privilegedagent.Response {
		r, e := privilegedagent.SendRequest(ctx, socket, op)
		if e != nil {
			return privilegedagent.Response{}
		}
		return r
	}
	neighbors := read("lan-neighbors").LANNeighbors
	if neighbors == nil || neighbors.Truncated {
		return nil
	}
	var index int
	for _, link := range cur.Interfaces {
		if link.Name == neighbors.Interface {
			index = link.Index
		}
	}
	if index <= 0 {
		return nil
	}
	zone := roles.Active().LAN
	neighbors.Interface = zone
	return devices.ObservedIDs(devices.Sources{
		Zone: zone, Neighbors: neighbors, Leases: read("lan-dhcp-leases").DHCPLeases,
		Reservations: read("reservation-list").Reservations,
		Traffic:      &network.DeviceTraffic{IFIndex: index, Since: cur.ClientsSince, Clients: cur.Clients},
	}, cur.SampledAt)
}

func segment(ip netip.Addr, prefixes []netip.Prefix) string {
	var best netip.Prefix
	for _, p := range prefixes {
		if p.Contains(ip) && p.Bits() > best.Bits() {
			best = p
		}
	}
	if !best.IsValid() {
		return "unknown"
	}
	return best.Masked().String()
}

// Measure only the LAN address counters. Interface counters describe other
// layers of the same traffic and must never contribute to these totals.
func difference(prev, cur *network.TrafficSnapshot, old, current owners) window {
	if prev == nil || cur == nil || cur.ClientsSince.IsZero() {
		return window{Bucket: Bucket{Unknown: true}}
	}
	dt := cur.SampledAt.Sub(prev.SampledAt)
	if dt < Interval/2 || dt > Interval+Interval/2 {
		return window{Bucket: Bucket{Unknown: true}}
	}
	if !cur.ClientsSince.Equal(prev.ClientsSince) {
		return window{Bucket: Bucket{Reset: true}}
	}
	before := make(map[netip.Addr]network.ClientTraffic, len(prev.Clients))
	for _, c := range prev.Clients {
		before[c.Address] = c
	}
	var w window
	generation := cur.ClientsSince.UTC().Format(time.RFC3339Nano)
	measured := len(cur.Clients) == 0 && len(before) == 0
	for _, c := range cur.Clients {
		ip := c.Address
		a, ok := before[ip]
		if !ok {
			w.Unknown = true
			continue
		}
		delete(before, ip)
		if c.Download.Bytes < a.Download.Bytes || c.Upload.Bytes < a.Upload.Bytes || c.Download.Packets < a.Download.Packets || c.Upload.Packets < a.Upload.Packets {
			w.Reset = true
			continue
		}
		v := Volume{Download: c.Download.Bytes - a.Download.Bytes, Upload: c.Upload.Bytes - a.Upload.Bytes}
		if !w.Volume.add(v) {
			w.Unknown = true
			continue
		}
		measured = true
		id := current[ip]
		if id != old[ip] {
			id = ""
		}
		if id != "" {
			if w.Ownership == nil {
				w.Ownership = make(map[string]Span)
			}
			w.Ownership[id] = Span{From: prev.SampledAt.UnixMilli(), Until: cur.SampledAt.UnixMilli()}
		}
		source := Source{Device: id, Address: ip.String(), Segment: segment(ip, cur.Prefixes), Generation: generation}
		w.Entries = append(w.Entries, Entry{Source: source, Volume: v})
	}
	if len(before) > 0 {
		w.Unknown = true
	}
	if measured {
		w.Observed = dt.Milliseconds()
	}
	return w
}
