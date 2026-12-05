package configplan

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os/exec"
	"slices"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

type Link struct {
	Name     string
	Index    int
	Prefixes []string
}

type Observed struct {
	Links      []Link
	Config     desiredstate.ImportReport
	WANProfile network.SelectedProfile
	LANProfile network.SelectedProfile
	Routes     []route
}

type route struct {
	Device      string `json:"dev"`
	Destination string `json:"dst"`
	Gateway     string `json:"gateway"`
	Metric      int    `json:"metric"`
	Family      string
}

// Observe performs only read operations. It keeps prefixes from both assigned
// addresses and directly connected kernel routes, including point-to-point links.
func Observe(ctx context.Context) (Observed, error) {
	report, err := desiredstate.InspectLegacy("/")
	if err != nil {
		return Observed{}, err
	}
	snapshot := Observed{Config: report}
	devices, err := net.Interfaces()
	if err != nil {
		return Observed{}, err
	}
	for _, dev := range devices {
		if dev.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := dev.Addrs()
		if err != nil {
			return Observed{}, err
		}
		link := Link{Name: dev.Name, Index: dev.Index}
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				link.Prefixes = append(link.Prefixes, prefix.String())
			}
		}
		snapshot.Links = append(snapshot.Links, link)
	}
	for _, family := range []string{"-4", "-6"} {
		data, err := exec.CommandContext(ctx, "/usr/sbin/ip", family, "-json", "route", "show").Output()
		if err != nil {
			return Observed{}, err
		}
		var routes []route
		if err := json.Unmarshal(data, &routes); err != nil {
			return Observed{}, err
		}
		for _, route := range routes {
			route.Family = family
			snapshot.Routes = append(snapshot.Routes, route)
			if route.Gateway != "" {
				continue
			}
			prefix, parseErr := netip.ParsePrefix(route.Destination)
			if parseErr != nil {
				if dest, err := netip.ParseAddr(route.Destination); err == nil {
					prefix = netip.PrefixFrom(dest, dest.BitLen())
				}
			}
			if prefix.IsValid() && prefix.Bits() != 0 {
				for i := range snapshot.Links {
					if snapshot.Links[i].Name == route.Device {
						snapshot.Links[i].Prefixes = append(snapshot.Links[i].Prefixes, prefix.String())
					}
				}
			}
		}
	}
	slices.SortFunc(snapshot.Routes, compareRoutes)
	slices.SortFunc(snapshot.Links, func(a, b Link) int { return a.Index - b.Index })
	for i := range snapshot.Links {
		prefixes := snapshot.Links[i].Prefixes
		slices.Sort(prefixes)
		snapshot.Links[i].Prefixes = slices.Compact(prefixes)
	}
	if snapshot.link(network.StaticWANInterface) != nil {
		snapshot.WANProfile, err = network.ReadSelectedProfile(ctx, network.StaticWANInterface)
		if err != nil {
			return Observed{}, err
		}
	}
	if snapshot.link(network.LANInterface) != nil {
		snapshot.LANProfile, err = network.ReadSelectedProfile(ctx, network.LANInterface)
		if err != nil {
			return Observed{}, err
		}
	}
	return snapshot, nil
}

func compareRoutes(a, b route) int {
	for _, field := range [][2]string{{a.Family, b.Family}, {a.Destination, b.Destination}, {a.Device, b.Device}, {a.Gateway, b.Gateway}} {
		if field[0] < field[1] {
			return -1
		}
		if field[0] > field[1] {
			return 1
		}
	}
	return a.Metric - b.Metric
}

func (s Observed) link(name string) *Link {
	for i := range s.Links {
		if s.Links[i].Name == name {
			return &s.Links[i]
		}
	}
	return nil
}
