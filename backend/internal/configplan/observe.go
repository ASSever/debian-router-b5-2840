package configplan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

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
	WANProfile selectedProfile
	LANProfile selectedProfile
	Routes     []route
}

type selectedProfile struct {
	File    string
	DropIns bool
}

// networkd stores NETWORK_FILE by ifindex in its readable per-link state.
// Full networkctl status can also query DHCP details restricted to root.
func readSelectedProfile(directory string, index int) (selectedProfile, error) {
	var selected selectedProfile
	file, err := os.Open(filepath.Join(directory, strconv.Itoa(index)))
	if errors.Is(err, fs.ErrNotExist) {
		return selected, nil
	}
	if err != nil {
		return selected, err
	}
	defer file.Close()
	const maxState = 64 << 10
	reader := &io.LimitedReader{R: file, N: maxState + 1}
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		key, value, _ := strings.Cut(scanner.Text(), "=")
		switch key {
		case "NETWORK_FILE":
			selected.File = value
		case "NETWORK_FILE_DROPINS":
			selected.DropIns = value != "" && value != `""`
		}
	}
	if reader.N == 0 {
		return selectedProfile{}, errors.New("networkd state exceeds read limit")
	}
	return selected, scanner.Err()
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
	const links = "/run/systemd/netif/links"
	if link := snapshot.link(network.StaticWANInterface); link != nil {
		snapshot.WANProfile, err = readSelectedProfile(links, link.Index)
		if err != nil {
			return Observed{}, err
		}
	}
	if link := snapshot.link(network.LANInterface); link != nil {
		snapshot.LANProfile, err = readSelectedProfile(links, link.Index)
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
