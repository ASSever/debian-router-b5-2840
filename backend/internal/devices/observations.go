package devices

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

const maxObservedDevices = 512
const maxDeviceAddresses = 64

type Key struct {
	Zone string `json:"zone"`
	MAC  string `json:"mac"`
}

type Address struct {
	IP              netip.Addr    `json:"ip"`
	Hostname        string        `json:"hostname,omitempty"`
	Leased          bool          `json:"leased"`
	Reserved        bool          `json:"reserved"`
	NUD             string        `json:"nud,omitempty"`
	Confidence      string        `json:"confidence"`
	Traffic         *TrafficDelta `json:"traffic,omitempty"`
	Reset           bool          `json:"reset,omitempty"`
	ConflictSources []string      `json:"conflict_sources,omitempty"`
}

type TrafficDelta struct {
	From     int64                `json:"from_ms"`
	Until    int64                `json:"until_ms"`
	Upload   network.TrafficCount `json:"upload"`
	Download network.TrafficCount `json:"download"`
}

type Sources struct {
	Zone         string
	Leases       *network.LANDHCPLeases
	Neighbors    *network.LANNeighbors
	Reservations *network.DHCPReservations
	Traffic      *network.DeviceTraffic
}

type observations struct {
	at          time.Time
	zone        string
	neighborsOK bool
	unavailable []string
	truncated   bool
	devices     map[Key][]Address
	samples     map[netip.Addr]counterSample
}

type counterSample struct {
	key     Key
	ifindex int
	epoch   time.Time
	counter network.ClientTraffic
}

func canonicalMAC(value string) string {
	mac, err := net.ParseMAC(value)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return ""
	}
	return mac.String()
}

func buildObservations(source Sources, at time.Time, previous observations) observations {
	result := observations{
		at: at, zone: source.Zone, devices: make(map[Key][]Address),
		samples: make(map[netip.Addr]counterSample), unavailable: []string{},
	}
	type binding struct {
		Key
		ip netip.Addr
	}
	addresses := make(map[binding]Address)
	owners := make(map[netip.Addr]int)
	add := func(rawMAC, rawIP string, update func(*Address)) {
		mac := canonicalMAC(rawMAC)
		ip, err := netip.ParseAddr(rawIP)
		if mac == "" || err != nil {
			return
		}
		id := binding{Key{source.Zone, mac}, ip}
		address, exists := addresses[id]
		if !exists {
			address.IP = ip
			owners[ip]++
		}
		update(&address)
		addresses[id] = address
	}
	if source.Leases == nil {
		result.unavailable = append(result.unavailable, "dhcp")
	} else {
		for _, lease := range source.Leases.Entries {
			if lease.ExpiresAt == nil || *lease.ExpiresAt > at.Unix() {
				add(lease.MAC, lease.Address, func(a *Address) {
					a.Leased, a.Hostname = true, lease.Hostname
				})
			}
		}
	}
	if source.Neighbors == nil || source.Neighbors.Interface != source.Zone {
		result.unavailable = append(result.unavailable, "neighbors")
	} else {
		result.neighborsOK = !source.Neighbors.Truncated
		result.truncated = source.Neighbors.Truncated
		for _, neighbor := range source.Neighbors.Entries {
			add(neighbor.MAC, neighbor.Address, func(a *Address) { a.NUD = neighbor.State })
		}
	}
	if source.Reservations == nil {
		result.unavailable = append(result.unavailable, "reservations")
	} else {
		for _, reservation := range source.Reservations.Entries {
			add(reservation.MAC, reservation.Address, func(a *Address) { a.Reserved = true })
		}
	}
	if source.Traffic == nil {
		result.unavailable = append(result.unavailable, "traffic")
	}
	byIP := make(map[netip.Addr]network.ClientTraffic)
	indices := make(map[netip.Addr]int)
	if result.neighborsOK && source.Leases != nil && source.Reservations != nil &&
		source.Traffic != nil && !source.Traffic.Since.IsZero() {
		for _, counter := range source.Traffic.Clients {
			byIP[counter.Address] = counter
		}
		for _, neighbor := range source.Neighbors.Entries {
			if address, err := netip.ParseAddr(neighbor.Address); err == nil {
				indices[address] = neighbor.IFIndex
			}
		}
	}

	conflicts := make(map[netip.Addr][]string)
	for key, a := range addresses {
		if owners[key.ip] > 1 {
			for _, s := range []struct {
				present bool
				name    string
			}{{a.Leased, "dhcp"}, {a.Reserved, "reservations"}, {a.NUD != "", "neighbors"}} {
				if s.present && !slices.Contains(conflicts[key.ip], s.name) {
					conflicts[key.ip] = append(conflicts[key.ip], s.name)
				}
			}
		}
	}
	for ip := range conflicts {
		slices.Sort(conflicts[ip])
	}
	keys := make([]binding, 0, len(addresses))
	for key := range addresses {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b binding) int {
		if a.MAC < b.MAC {
			return -1
		}
		if a.MAC > b.MAC {
			return 1
		}
		return a.ip.Compare(b.ip)
	})
	for _, key := range keys {
		a := addresses[key]
		existing, known := result.devices[key.Key]
		if (!known && len(result.devices) >= maxObservedDevices) || len(existing) >= maxDeviceAddresses {
			result.truncated = true
			continue
		}
		a.Confidence = "indicated"
		if owners[key.ip] > 1 {
			a.Confidence = "conflict"
			a.ConflictSources = conflicts[key.ip]
		} else if a.NUD == "REACHABLE" {
			a.Confidence = "observed"
			if current, ok := byIP[key.ip]; ok && indices[key.ip] == source.Traffic.IFIndex {
				sample := counterSample{key.Key, source.Traffic.IFIndex, source.Traffic.Since, current}
				result.samples[key.ip] = sample
				if prior, ok := previous.samples[key.ip]; ok && prior.key == sample.key && !previous.truncated {
					switch {
					case prior.ifindex != sample.ifindex || !prior.epoch.Equal(sample.epoch):
						a.Reset = true
					case at.Sub(previous.at) >= SampleInterval/2 && at.Sub(previous.at) <= SampleInterval*3/2:
						a.Traffic = counterDelta(prior.counter, current)
						if a.Traffic == nil {
							a.Reset = true
						} else {
							a.Traffic.From, a.Traffic.Until = previous.at.UnixMilli(), at.UnixMilli()
						}
					}
				}
			}
		}
		result.devices[key.Key] = append(existing, a)
	}
	return result
}

func counterDelta(before, after network.ClientTraffic) *TrafficDelta {
	if after.Upload.Bytes < before.Upload.Bytes || after.Upload.Packets < before.Upload.Packets ||
		after.Download.Bytes < before.Download.Bytes || after.Download.Packets < before.Download.Packets {
		return nil
	}
	return &TrafficDelta{
		Upload:   network.TrafficCount{Bytes: after.Upload.Bytes - before.Upload.Bytes, Packets: after.Upload.Packets - before.Upload.Packets},
		Download: network.TrafficCount{Bytes: after.Download.Bytes - before.Download.Bytes, Packets: after.Download.Packets - before.Download.Packets},
	}
}

// ID is the same zone-scoped key used in traffic history. Only call it on
// normalized keys from the registry, never on a display name or IP.
func (k Key) ID() string {
	digest := sha256.Sum256([]byte(k.Zone + "\x00" + k.MAC))
	return hex.EncodeToString(digest[:16])
}

// ObservedIDs uses the registry's conflict and freshness checks without
// opening its database. A device is scoped to the physical LAN role.
func ObservedIDs(source Sources, at time.Time) map[netip.Addr]string {
	obs := buildObservations(source, at, observations{})
	if obs.truncated {
		return nil
	}
	ids := make(map[netip.Addr]string, len(obs.samples))
	for ip, s := range obs.samples {
		ids[ip] = s.key.ID()
	}
	return ids
}
