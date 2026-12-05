package network

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
)

// SelectedProfile is the profile actually selected by systemd-networkd.
// An empty File indicates that the link has no selected networkd profile.
type SelectedProfile struct {
	File    string   `json:"NetworkFile"`
	DropIns []string `json:"NetworkFileDropins"`
}

func ReadSelectedProfile(ctx context.Context, name string) (SelectedProfile, error) {
	var selected SelectedProfile
	if !ValidInterfaceName(name) {
		return selected, errors.New("invalid interface name")
	}
	data, err := runNetworkctl(ctx, name)
	if err != nil {
		return selected, err
	}
	err = json.Unmarshal(data, &selected)
	return selected, err
}

// PreviewLAN renders the same complete profile used by the LAN manager.
func PreviewLAN(config LANConfig) ([]byte, error) {
	if err := ValidateLAN(config); err != nil {
		return nil, err
	}
	return renderLANNetwork(config), nil
}

// ValidateRoutingPreview uses the normal routing grammar and additionally
// checks IPv4 next hops against the prospective connected WAN prefixes.
func ValidateRoutingPreview(lan LANConfig, config RoutingConfig, wan []string) error {
	if err := ValidateLAN(lan); err != nil {
		return err
	}
	canonical, err := normalizeRouting(lan, config)
	if err != nil {
		return err
	}
	prefixes := make([]netip.Prefix, 0, len(wan))
	for _, value := range wan {
		if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Addr().Is4() {
			prefixes = append(prefixes, prefix)
		}
	}
	for _, route := range canonical.Routes {
		if netip.MustParseAddr(route.Gateway).Is4() && !usableWANRoute(route, prefixes) {
			return ErrRoutingGateway
		}
	}
	return nil
}

func ValidateFirewallPreview(lan LANConfig, rules FirewallRules) error {
	if err := ValidateLAN(lan); err != nil {
		return err
	}
	_, err := normalizeFirewallRules(lan, rules)
	return err
}
