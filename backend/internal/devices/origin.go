package devices

import (
	"strings"
	"time"
)

// Confirms matches the card's stable zone/MAC identity and its entire ordered
// set of usable addresses against fresh sources, independent of the UI poll.
func (s Sources) Confirms(origin string, now time.Time) bool {
	if s.Zone == "" || s.Leases == nil || s.Reservations == nil || s.Reservations.Zone != s.Zone ||
		s.Neighbors == nil || s.Neighbors.Interface != s.Zone {
		return false
	}
	id, ips, ok := strings.Cut(origin, " ")
	if !ok || len(id) != 32 || len(ips) == 0 || len(ips) > maxDeviceAddresses*46 {
		return false
	}
	obs := buildObservations(s, now, observations{})
	if obs.truncated {
		return false
	}
	for k, addresses := range obs.devices {
		if k.ID() != id {
			continue
		}
		current := make([]string, 0, len(addresses))
		for _, a := range addresses {
			if a.Confidence != "conflict" && (a.Leased || a.Confidence == "observed") {
				current = append(current, a.IP.String())
			}
		}
		return strings.Join(current, " ") == ips
	}
	return false
}
