package network

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

func (r StaticRoute) defaults() StaticRoute {
	if r.Metric == 0 {
		r.Metric = staticRouteMetric
	}
	if r.Interface == "" {
		r.Interface = "wan"
	}
	return r
}

func (r StaticRoute) validOptions() bool {
	switch r.Interface {
	case "", "wan", "ethernet", "wan-vlan", "pppoe":
	default:
		return false
	}
	return r.Metric >= 0 && r.Metric <= 65535 && r.Metric != wanLinkMetric && r.Metric != 12 && r.Metric != 32767 && len(r.Comment) <= 96 && utf8.ValidString(r.Comment) && strings.IndexFunc(r.Comment, unicode.IsControl) < 0
}

func (r StaticRoute) matchesDevice(dev string) bool {
	return isFirewallWAN(dev) && (r.Interface == "wan" || r.Interface == "" || r.Interface == routeInterface(dev))
}

type routeKey struct {
	Destination string
	Metric      int
}
type installedStatic struct {
	Key      routeKey
	Gateway  string
	Device   string
	Protocol string
}

func staticIdentity(r firewallRoute) installedStatic {
	protocol := r.Protocol
	if protocol == "" {
		protocol = "boot"
	}
	return installedStatic{routeKey{routingDestination(r.Destination), r.Metric}, r.Gateway, r.Device, protocol}
}

func staticCandidate(r firewallRoute) bool {
	return isFirewallWAN(r.Device) && r.Gateway != "" && (r.Type == "" || r.Type == "unicast") && slices.Contains(r.Flags, "onlink")
}

func (m *StaticWANManager) installedPath(family string) string {
	return filepath.Join(filepath.Dir(m.statePath), "installed-routes"+family+".json")
}

// Legacy routes used ip's default protocol (boot), metric 26 and onlink.
// Adopt only an exact match to the previous saved configuration, before
// replacing it. An empty inventory is significant after migration.
func (m *StaticWANManager) staticInventory(family string, current []firewallRoute) ([]installedStatic, error) {
	return m.readStaticInventory(family, current, true)
}

// A comparison must never adopt an old route or write its inventory.
func (m *StaticWANManager) readStaticInventory(family string, current []firewallRoute, adopt bool) ([]installedStatic, error) {
	path := m.installedPath(family)
	data, exists, _, err := readStaticWANFile(path)
	if err != nil {
		return nil, err
	}
	var owned []installedStatic
	if exists {
		if json.Unmarshal(data, &owned) != nil || len(owned) > 24 {
			return nil, ErrRoutingResources
		}
		return owned, nil
	}
	config, err := m.readRouting()
	if err != nil {
		return nil, err
	}
	for _, r := range current {
		id := staticIdentity(r)
		if !staticCandidate(r) || id.Protocol != "boot" || id.Key.Metric != staticRouteMetric {
			continue
		}
		for _, desired := range config.Routes {
			if desired.Metric == staticRouteMetric && desired.Destination == id.Key.Destination && desired.Gateway == id.Gateway && desired.matchesDevice(id.Device) {
				owned = append(owned, id)
				break
			}
		}
	}
	if !adopt {
		return owned, nil
	}
	return owned, writeJSONFile(path, owned)
}

func (m *StaticWANManager) checkStaticConflicts(ctx context.Context, config RoutingConfig) error {
	for _, family := range []string{"-4", "-6"} {
		var routes []firewallRoute
		var err error
		if family == "-4" {
			routes, err = m.policyRoutes(ctx)
		} else {
			routes, err = m.ipv6Routes(ctx)
		}
		if err != nil {
			return err
		}
		owned, err := m.readStaticInventory(family, routes, false)
		if err != nil {
			return err
		}
		for _, r := range routes {
			id := staticIdentity(r)
			if staticCandidate(r) && slices.Contains(owned, id) {
				continue
			}
			for _, want := range config.Routes {
				if want.Destination == id.Key.Destination && want.Metric == id.Key.Metric {
					return ErrRoutingResources
				}
			}
		}
	}
	return nil
}

func hasStaticRoute(routes []firewallRoute, desired StaticRoute, device string) bool {
	for _, r := range routes {
		if staticCandidate(r) && r.Metric == desired.defaults().Metric && r.Device == device && r.Gateway == desired.Gateway && routingDestination(r.Destination) == desired.Destination {
			return true
		}
	}
	return false
}

func (m *StaticWANManager) syncStaticRoutes(ctx context.Context, config RoutingConfig, device, family, table string, current []firewallRoute) error {
	owned, err := m.staticInventory(family, current)
	if err != nil {
		return err
	}
	var prefixes []netip.Prefix
	if device != "" && len(config.Routes) != 0 {
		prefixes, err = interfacePrefixes(device)
		if err != nil {
			return err
		}
	}
	wanted := map[routeKey]StaticRoute{}
	for _, r := range config.Routes {
		r = r.defaults()
		if !r.matchesDevice(device) {
			continue
		}
		gw := netip.MustParseAddr(r.Gateway)
		if family == "-4" && gw.Is4() && usableWANRoute(r, prefixes) || family == "-6" && gw.Is6() {
			wanted[routeKey{r.Destination, r.Metric}] = r
		}
	}
	// Validate every collision before deleting any old entry.
	for _, r := range current {
		id := staticIdentity(r)
		if _, ok := wanted[id.Key]; ok && (!staticCandidate(r) || !slices.Contains(owned, id)) {
			return ErrRoutingResources
		}
	}
	var keep []installedStatic
	for _, r := range current {
		id := staticIdentity(r)
		if !staticCandidate(r) || !slices.Contains(owned, id) {
			continue
		}
		if want, ok := wanted[id.Key]; ok && device == r.Device && want.Gateway == r.Gateway {
			keep = append(keep, id)
			continue
		}
		if err := m.lanNetAdmin(ctx, ipBinary, family, "route", "del", id.Key.Destination, "via", id.Gateway, "dev", id.Device, "table", table, "proto", id.Protocol, "metric", strconv.Itoa(id.Key.Metric)); err != nil {
			return err
		}
	}
	path := m.installedPath(family)
	if !slices.Equal(keep, owned) {
		if err := writeJSONFile(path, keep); err != nil {
			return err
		}
	}
	for key, r := range wanted {
		if hasStaticRoute(current, r, device) {
			continue
		}
		// add, never replace: a concurrent foreign insertion must win.
		args := []string{ipBinary, family, "route", "add", r.Destination, "via", r.Gateway, "dev", device, "onlink", "table", table, "proto", "static", "metric", strconv.Itoa(r.Metric)}
		if err := m.lanNetAdmin(ctx, args...); err != nil {
			return err
		}
		keep = append(keep, installedStatic{key, r.Gateway, device, "static"})
		if err := writeJSONFile(path, keep); err != nil {
			args[3] = "del"
			if cleanup := m.lanNetAdmin(ctx, args...); cleanup != nil {
				return cleanup
			}
			return err
		}
	}
	return nil
}

// Releasing the policy table must also preserve unrelated routes that
// arrived after activation. Only remove the project's exact route shapes.
func (m *StaticWANManager) releasePolicyRoutes(ctx context.Context, family, table string, routes []firewallRoute) error {
	if err := m.syncStaticRoutes(ctx, RoutingConfig{}, "", family, table, routes); err != nil {
		return err
	}
	for _, r := range routes {
		if r.Protocol != "" && r.Protocol != "boot" {
			continue
		}
		args := []string{ipBinary, family, "route", "del"}
		switch {
		case autoFallback(r):
			args = append(args, "unreachable", "default")
		case r.Destination == "default" && r.Metric == wanRouteMetric && isFirewallWAN(r.Device):
			args = append(args, "default")
			if r.Gateway != "" {
				args = append(args, "via", r.Gateway)
			}
			args = append(args, "dev", r.Device)
		case r.Metric == wanLinkMetric && r.Gateway == "" && isFirewallWAN(r.Device) && routingDestination(r.Destination) != "":
			args = append(args, routingDestination(r.Destination), "dev", r.Device)
		default:
			continue
		}
		args = append(args, "proto", "boot", "table", table, "metric", strconv.Itoa(r.Metric))
		if err := m.lanNetAdmin(ctx, args...); err != nil {
			return err
		}
	}
	return nil
}
