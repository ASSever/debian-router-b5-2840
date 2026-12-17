package network

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const maxLANNeighbors = 256
const maxNeighborOutput = 512 << 10
const LANNeighborResponseLimit = 64 << 10

var ErrLANNeighborsUnavailable = errors.New("lan_neighbors_unavailable")

type LANNeighbor struct {
	Address string `json:"address"`
	IFIndex int    `json:"ifindex"`
	Zone    string `json:"zone,omitempty"`
	MAC     string `json:"mac,omitempty"`
	State   string `json:"state"`
}

type LANNeighbors struct {
	Interface  string        `json:"interface"`
	ObservedAt time.Time     `json:"observed_at"`
	Entries    []LANNeighbor `json:"entries"`
	Truncated  bool          `json:"truncated"`
}

func ReadLANNeighbors(ctx context.Context) (LANNeighbors, error) {
	active := roles.Active()
	device, err := net.InterfaceByName(LANDevice())
	if err != nil || active.LAN == active.WAN || active.LAN == active.Management || device.Flags&net.FlagLoopback != 0 {
		return LANNeighbors{}, ErrLANNeighborsUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/ip", "-json", "neigh", "show", "dev", device.Name, "nud", "all")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return LANNeighbors{}, ErrLANNeighborsUnavailable
	}
	if err := cmd.Start(); err != nil {
		return LANNeighbors{}, ErrLANNeighborsUnavailable
	}
	data, readErr := io.ReadAll(io.LimitReader(pipe, maxNeighborOutput+1))
	if readErr != nil || len(data) > maxNeighborOutput {
		cancel()
		_ = cmd.Wait()
		return LANNeighbors{}, ErrLANNeighborsUnavailable
	}
	if err := cmd.Wait(); err != nil {
		return LANNeighbors{}, ErrLANNeighborsUnavailable
	}
	current, err := net.InterfaceByName(device.Name)
	if err != nil || current.Index != device.Index {
		return LANNeighbors{}, ErrLANNeighborsUnavailable
	}
	return parseLANNeighbors(data, device, time.Now().UTC())
}

func parseLANNeighbors(data []byte, device *net.Interface, observed time.Time) (LANNeighbors, error) {
	var records []struct {
		Address string   `json:"dst"`
		Device  string   `json:"dev"`
		MAC     string   `json:"lladdr"`
		States  []string `json:"state"`
	}
	if err := json.Unmarshal(data, &records); err != nil || records == nil {
		return LANNeighbors{}, ErrLANNeighborsUnavailable
	}
	result := LANNeighbors{Interface: device.Name, ObservedAt: observed, Entries: make([]LANNeighbor, 0)}
	seen := make(map[netip.Addr]bool)
	for _, record := range records {
		// iproute2 can omit dev when the dump already selects one device.
		if record.Device != "" && record.Device != device.Name {
			continue
		}
		address, err := netip.ParseAddr(record.Address)
		if err != nil || address.Zone() != "" || address.Is4In6() || address.IsMulticast() ||
			address.IsUnspecified() || address.IsLoopback() || address == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
			seen[address] {
			continue
		}
		if len(result.Entries) == maxLANNeighbors {
			result.Truncated = true
			break
		}
		seen[address] = true
		entry := LANNeighbor{Address: address.String(), IFIndex: device.Index, State: neighborState(record.States)}
		if address.Is6() && address.IsLinkLocalUnicast() {
			entry.Zone = device.Name
		}
		if mac, err := net.ParseMAC(record.MAC); err == nil && len(mac) == 6 {
			entry.MAC = mac.String()
		}
		result.Entries = append(result.Entries, entry)
	}
	return result, nil
}

func neighborState(states []string) string {
	if len(states) == 1 {
		switch states[0] {
		case "REACHABLE", "STALE", "FAILED", "INCOMPLETE", "DELAY", "PROBE", "PERMANENT", "NOARP", "NONE":
			return states[0]
		}
	}
	return "unknown"
}
