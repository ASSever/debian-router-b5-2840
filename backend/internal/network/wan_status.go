package network

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type WANStatus struct {
	ObservedAt       time.Time    `json:"observed_at"`
	PhysicalDevice   string       `json:"physical_device"`
	EffectiveDevice  string       `json:"effective_device,omitempty"`
	Carrier          *bool        `json:"carrier"`
	SpeedMbps        *int         `json:"speed_mbps"`
	Protocol         string       `json:"protocol"`
	State            string       `json:"state"`
	IPv4             wanIPProfile `json:"ipv4"`
	IPv6             wanIPProfile `json:"ipv6"`
	IPv4Scope        string       `json:"ipv4_scope"`
	PublicIPv4       string       `json:"public_ipv4,omitempty"`
	PublicIPv4Status string       `json:"public_ipv4_status"`
	Internet         string       `json:"internet"`
	Lease            *WANLease    `json:"dhcp_lease,omitempty"`
	SessionSeconds   *uint64      `json:"session_seconds,omitempty"`
	LastError        string       `json:"last_error,omitempty"`
}

func (m *StaticWANManager) ReadWANStatus(ctx context.Context) (WANStatus, error) {
	profile, err := m.ReadWANProfile(ctx)
	if err != nil {
		return WANStatus{}, err
	}
	now := time.Now().UTC()
	status := WANStatus{
		ObservedAt: now, PhysicalDevice: profile.PhysicalDevice, EffectiveDevice: profile.EffectiveDevice,
		Carrier: profile.PhysicalCarrier, Protocol: profile.Protocol, State: profile.State,
		IPv4: profile.IPv4, IPv6: profile.IPv6, IPv4Scope: wanIPv4Scope(profile.IPv4.Addresses),
		PublicIPv4Status: "unknown", Internet: "unknown", Lease: profile.DHCPLease,
	}
	if status.Carrier != nil && *status.Carrier {
		status.SpeedMbps = readSpeed(filepath.Join(sysfsInterfacesDirectory, profile.PhysicalDevice, "speed"))
	}
	if status.Carrier != nil && !*status.Carrier {
		status.Internet, status.LastError = "down", "link_down"
	} else if profile.Source == "managed" && (profile.State == "waiting" || profile.State == "released") {
		status.Internet, status.LastError = "down", "no_address"
	}
	if status.Protocol == "pppoe" && status.LastError != "link_down" {
		journal, err := m.run(ctx, "/usr/bin/journalctl", "--boot", "--unit="+pppoeService,
			"--invocation=0", "--lines=48", "--no-pager", "--output=json", "--output-fields=MESSAGE")
		if err == nil {
			observePPPoEJournal(&status, journal)
		}
	}
	return status, nil
}

func observePPPoEJournal(status *WANStatus, journal string) {
	var established time.Time
	var peer string
	var resolvers []string
	for _, line := range strings.Split(journal, "\n") {
		var entry struct {
			Message string
			Stamp   string `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal([]byte(line), &entry) != nil {
			continue
		}
		message := strings.ToLower(entry.Message)
		fields := strings.Fields(message)
		switch {
		case len(fields) == 4 && slices.Equal(fields[:3], []string{"local", "ip", "address"}):
			established, peer, resolvers = time.Time{}, "", nil
			address, err := netip.ParseAddr(fields[3])
			if err == nil && status.State == "connected" && slices.ContainsFunc(status.IPv4.Addresses, func(raw string) bool {
				prefix, err := netip.ParsePrefix(raw)
				return err == nil && prefix.Addr() == address
			}) {
				stamp, err := strconv.ParseInt(entry.Stamp, 10, 64)
				if err == nil && stamp > 0 {
					candidate := time.UnixMicro(stamp)
					if !candidate.After(status.ObservedAt) {
						established = candidate
						status.LastError = ""
					}
				}
			}
		case len(fields) == 4 && slices.Equal(fields[:3], []string{"remote", "ip", "address"}):
			peer = validWANIPv4(fields[3])
		case len(fields) == 4 && (fields[0] == "primary" || fields[0] == "secondary") &&
			fields[1] == "dns" && fields[2] == "address":
			if server := validWANIPv4(fields[3]); server != "" {
				resolvers = append(resolvers, server)
			}
		case strings.Contains(message, "authentication failed"), strings.Contains(message, "failed to authenticate"):
			status.LastError = "pppoe_auth_failed"
		case strings.Contains(message, "timeout waiting for pado"), strings.Contains(message, "no response to padi"):
			status.LastError = "pppoe_no_peer"
		case strings.Contains(message, "connection terminated"), strings.Contains(message, "modem hangup"):
			established, peer, resolvers = time.Time{}, "", nil
			if status.LastError == "" || status.LastError == "no_address" {
				status.LastError = "pppoe_disconnected"
			}
		}
	}
	if established.IsZero() {
		return
	}
	seconds := uint64(status.ObservedAt.Sub(established) / time.Second)
	status.SessionSeconds = &seconds
	if peer != "" && len(status.IPv4.Gateways) == 0 {
		status.IPv4.Gateways = []string{peer}
	}
	if len(status.IPv4.DNS) == 0 && len(resolvers) != 0 {
		status.IPv4.DNS = uniqueSorted(resolvers)
	}
}

func validWANIPv4(value string) string {
	address, err := netip.ParseAddr(value)
	if err == nil && address.Is4() && isUsableIPv4(address) {
		return address.String()
	}
	return ""
}

var sharedWANRange = netip.MustParsePrefix("100.64.0.0/10")

// Special addresses do not demonstrate public reachability. Addresses in the
// public class are interface addresses, never externally observed addresses.
var specialWANRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func wanIPv4Scope(addresses []string) string {
	var scopes []string
	for _, value := range addresses {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() {
			continue
		}
		address := prefix.Addr()
		scope := "public"
		switch {
		case address.IsPrivate():
			scope = "private"
		case sharedWANRange.Contains(address):
			scope = "cgnat"
		case !address.IsGlobalUnicast() || slices.ContainsFunc(specialWANRanges, func(r netip.Prefix) bool {
			return r.Contains(address)
		}):
			scope = "special"
		}
		scopes = append(scopes, scope)
	}
	if len(scopes) == 0 {
		return "unknown"
	}
	if slices.ContainsFunc(scopes, func(scope string) bool { return scope != scopes[0] }) {
		return "mixed"
	}
	return scopes[0]
}
