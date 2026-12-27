package network

import "github.com/ASSever/debian-router-b5-2840/backend/internal/roles"

// ValidateNetworkOptions is offline. The caller supplies logical bridge
// members and checks the backup port reference separately.
func ValidateNetworkOptions(lan LANConfig, dns LANDNSConfig, routes RoutingConfig, rules FirewallRules, reservations []DHCPReservation) error {
	names := roles.Resolver{WAN: "wan", LAN: "lan", Management: "management"}
	if validateLANFor(lan, names) != nil || routes.Backup != nil {
		return errProfileSet
	}
	if _, err := normalizeRouting(lan, routes); err != nil {
		return err
	}
	if _, err := normalizeFirewallRules(lan, rules); err != nil {
		return err
	}
	if ValidateLANDNS(dns) != nil || lanUsesDNSAddress(lan, dns) {
		return ErrInvalidLANDNS
	}
	seen := map[string]bool{}
	for _, r := range reservations {
		if r.MAC == "" || normalizeReservationMAC(r.MAC) != r.MAC || !validReservationAddress(lan, r.Address) || seen[r.MAC] || seen[r.Address] {
			return ErrReservationInvalid
		}
		seen[r.MAC], seen[r.Address] = true, true
	}
	return nil
}
