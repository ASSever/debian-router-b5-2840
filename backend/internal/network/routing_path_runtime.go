package network

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type PathStatus struct {
	Priority int    `json:"priority"`
	Mark     string `json:"mark"`
	Table    string `json:"table,omitempty"`
	Selected string `json:"selected"`
	Packets  uint64 `json:"packets"`
}

// The two address families have independent RPDBs. An empty table falls
// through to the existing ingress rule. The strict table never falls through.
type pathSlot struct {
	family, table string
	mark          int
}

var pathSlots = []pathSlot{
	{"-4", "24180", pbrPrefer}, {"-4", "24181", pbrRequire},
	{"-6", "24180", pbrPrefer}, {"-6", "24181", pbrRequire},
}

func (s pathSlot) key() string { return s.family + "/" + s.table }

type pathHop struct{ Device, Gateway string }
type pathOwner struct {
	Boot  string
	Slots map[string]pathHop
}
type pathLive struct{ rule, guard, route bool }
type pathSnapshot struct {
	owner pathOwner
	live  map[pathSlot]*pathLive
	nft   string
}

func (m *StaticWANManager) pathFile() string {
	return filepath.Join(filepath.Dir(m.statePath), "pbr-runtime.json")
}

func pathGatewayUsable(h pathHop, prefixes []netip.Prefix) bool {
	gw, err := netip.ParseAddr(h.Gateway)
	if err != nil || !isFirewallWAN(h.Device) {
		return false
	}
	ok := false
	for _, p := range prefixes {
		if p.Addr() == gw {
			return false
		}
		if p.Contains(gw) && (gw.Is6() || p.Bits() >= 31 || usableLANAddress(p.Masked(), gw)) {
			ok = true
		}
	}
	return ok
}

func (m *StaticWANManager) checkPathGateways(ctx context.Context, config RoutingConfig, dev string) error {
	for _, p := range config.Paths {
		if p.Path == "direct" {
			continue
		}
		if dev == "" || dev != m.ipv6Device() {
			return ErrRoutingWAN
		}
		prefixes, err := interfacePrefixes(dev)
		if err != nil {
			return ErrRoutingWAN
		}
		if config.IPv6 != nil && p.family() == "-6" && !netip.MustParseAddr(p.Gateway).IsLinkLocalUnicast() {
			prefixes = []netip.Prefix{netip.MustParsePrefix(config.IPv6.WANAddress)}
		}
		if !pathGatewayUsable(pathHop{dev, p.Gateway}, prefixes) {
			return ErrRoutingGateway
		}
	}
	return nil
}

// Fail closed on unfamiliar nft mark expressions. The project packet
// processor only reads and modifies the independent bits below.
func conflictingMarks(rules string) bool {
	own := false
	known := strings.NewReplacer("meta mark set meta mark | 0x02000000", "", "meta mark set meta mark & 0xfdffffff", "", "meta mark & 0x40000000", "", "meta mark & 0x01000000", "", "meta mark & 0x02000000", "")
	for _, line := range strings.Split(rules, "\n") {
		if strings.HasPrefix(line, "table ") {
			own = line == "table inet "+firewallTable+" {"
		}
		if !own && strings.Contains(known.Replace(line), "mark ") {
			return true
		}
	}
	return false
}

func (s *pathSnapshot) inspectRules(family, raw string) error {
	var rows []map[string]any
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return err
	}
	for _, row := range rows {
		reserved := false
		for _, slot := range pathSlots {
			if slot.family != family {
				continue
			}
			if fmt.Sprint(row["priority"]) != slot.table && fmt.Sprint(row["table"]) != slot.table {
				continue
			}
			_, owned := s.owner.Slots[slot.key()]
			if !owned || s.live[slot].rule || len(row) != 6 || row["src"] != "all" || fmt.Sprint(row["priority"]) != slot.table || fmt.Sprint(row["table"]) != slot.table || fmt.Sprint(row["protocol"]) != "242" || row["fwmark"] != fmt.Sprintf("%#x", slot.mark) || row["fwmask"] != fmt.Sprintf("%#x", pbrMask) {
				return ErrRoutingResources
			}
			s.live[slot].rule = true
			reserved = true
		}
		if _, marked := row["fwmark"]; marked && !reserved {
			mask, err := strconv.ParseUint(fmt.Sprint(row["fwmask"]), 0, 32)
			if err != nil || mask&pbrMask != 0 {
				return ErrRoutingResources
			}
		}
	}
	return nil
}

func (s *pathSnapshot) inspectRoutes(family string, all []firewallRoute) error {
	for _, r := range all {
		for _, slot := range pathSlots {
			if slot.family != family || strings.Trim(string(r.Table), "\"") != slot.table {
				continue
			}
			h, owned := s.owner.Slots[slot.key()]
			live := s.live[slot]
			if !owned || r.Protocol != "static" || r.Destination != "default" {
				return ErrRoutingResources
			}
			switch {
			case !live.guard && slot.mark == pbrRequire && r.Type == "unreachable" && r.Metric == 32767 && r.Gateway == "":
				live.guard = true
			case !live.route && (r.Type == "" || r.Type == "unicast") && r.Metric == 94 && r.Device == h.Device && r.Gateway == h.Gateway && r.Gateway != "":
				live.route = true
			default:
				return ErrRoutingResources
			}
		}
	}
	return nil
}

func (m *StaticWANManager) inspectPaths(ctx context.Context, enabled bool) (*pathSnapshot, error) {
	data, exists, _, err := readStaticWANFile(m.pathFile())
	if err != nil || !exists && !enabled {
		return nil, err
	}
	boot, err := currentBoot()
	if err != nil {
		return nil, err
	}
	s := &pathSnapshot{live: map[pathSlot]*pathLive{}}
	if exists && json.Unmarshal(data, &s.owner) != nil {
		return nil, ErrRoutingResources
	}
	if s.owner.Boot != boot || s.owner.Slots == nil {
		s.owner = pathOwner{boot, map[string]pathHop{}}
	}
	for _, slot := range pathSlots {
		s.live[slot] = &pathLive{}
	}
	for _, family := range []string{"-4", "-6"} {
		raw, err := m.run(ctx, ipBinary, family, "-json", "rule", "show")
		if err != nil {
			return nil, err
		}
		if err = s.inspectRules(family, raw); err != nil {
			return nil, err
		}
		var routes []firewallRoute
		if family == "-4" {
			routes, err = m.ipRoutes(ctx, "table", "all")
		} else {
			routes, err = m.allIPv6Routes(ctx)
		}
		if err != nil {
			return nil, err
		}
		if err = s.inspectRoutes(family, routes); err != nil {
			return nil, err
		}
	}
	if enabled {
		s.nft, err = m.runNetAdmin(ctx, "/usr/sbin/nft", "list", "ruleset")
		if err != nil {
			return nil, err
		}
		if conflictingMarks(s.nft) {
			return nil, ErrRoutingResources
		}
	}
	return s, nil
}

func (m *StaticWANManager) pathReachable(ctx context.Context, h pathHop) (bool, error) {
	prefixes, err := interfacePrefixes(h.Device)
	if err != nil || !pathGatewayUsable(h, prefixes) {
		return false, nil
	}
	raw, err := m.run(ctx, ipBinary, "-json", "neigh", "show", "dev", h.Device, "to", h.Gateway)
	if err != nil {
		return false, err
	}
	var rows []struct {
		State []string `json:"state"`
	}
	if err = json.Unmarshal([]byte(raw), &rows); err != nil {
		return false, err
	}
	for _, r := range rows {
		for _, valid := range []string{"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"} {
			if slices.Contains(r.State, valid) {
				return true, nil
			}
		}
	}
	// Ask Linux to resolve only the configured on-link neighbor. NTF_USE
	// starts ARP/NDP without supplying a link address. Keep fallback active
	// until a subsequent observation confirms a usable state.
	if len(rows) == 0 || slices.Contains(rows[0].State, "FAILED") {
		op := "add"
		if len(rows) > 0 {
			op = "change"
		}
		_ = m.lanNetAdmin(ctx, ipBinary, "neigh", op, h.Gateway, "dev", h.Device, "use")
	}
	return false, nil
}

func (m *StaticWANManager) syncPathSlot(ctx context.Context, s *pathSnapshot, slot pathSlot, want pathHop, reachable bool) error {
	live := s.live[slot]
	key := slot.key()
	old, owned := s.owner.Slots[key]
	enabled := want.Gateway != ""
	change := func(kind, op string, fields ...string) error {
		args := []string{ipBinary, slot.family, kind, op}
		return m.lanNetAdmin(ctx, append(args, fields...)...)
	}
	rule := func(op string) error {
		return change("rule", op, "priority", slot.table, "fwmark", fmt.Sprintf("%#x/%#x", slot.mark, pbrMask), "lookup", slot.table, "protocol", "242")
	}
	guard := func(op string) error {
		return change("route", op, "unreachable", "default", "table", slot.table, "proto", "static", "metric", "32767")
	}
	route := func(op string, h pathHop) error {
		return change("route", op, "default", "via", h.Gateway, "dev", h.Device, "onlink", "table", slot.table, "proto", "static", "metric", "94")
	}
	if !enabled && live.rule {
		if err := rule("del"); err != nil {
			return err
		}
	}
	if live.route && (!reachable || want != old) {
		if err := route("del", old); err != nil {
			return err
		}
		live.route = false
	}
	if !enabled {
		if live.guard {
			if err := guard("del"); err != nil {
				return err
			}
		}
		if owned {
			delete(s.owner.Slots, key)
			return writeJSONFile(m.pathFile(), s.owner)
		}
		return nil
	}
	// Record intent before the first add so a partial transaction can unwind.
	if old != want {
		s.owner.Slots[key] = want
		if err := writeJSONFile(m.pathFile(), s.owner); err != nil {
			return err
		}
	}
	if slot.mark == pbrRequire && !live.guard {
		if err := guard("add"); err != nil {
			return err
		}
	}
	if reachable && !live.route {
		if err := route("add", want); err != nil {
			return err
		}
	}
	if !live.rule {
		return rule("add")
	}
	return nil
}

func (m *StaticWANManager) syncPaths(ctx context.Context, paths []PathPolicy, dev string, prune bool) error {
	s, err := m.inspectPaths(ctx, len(paths) > 0)
	if err != nil || s == nil {
		return err
	}
	for _, slot := range pathSlots {
		var want pathHop
		reachable := false
		for _, p := range paths {
			if slot.family == p.family() && slot.mark == p.mark() {
				want = pathHop{m.ipv6Device(), p.Gateway}
				if dev == want.Device {
					reachable, err = m.pathReachable(ctx, want)
					if err != nil {
						return err
					}
				}
				break
			}
		}
		if !prune && want.Gateway == "" {
			continue
		}
		if err = m.syncPathSlot(ctx, s, slot, want, reachable); err != nil {
			return err
		}
	}
	if len(s.owner.Slots) == 0 {
		return removeRegularFile(m.pathFile())
	}
	return nil
}

func (m *StaticWANManager) pathStatus(ctx context.Context, paths []PathPolicy) ([]PathStatus, bool) {
	if len(paths) == 0 {
		_, exists, _, err := readStaticWANFile(m.pathFile())
		return nil, err == nil && !exists
	}
	s, err := m.inspectPaths(ctx, true)
	if err != nil {
		return nil, false
	}
	counts, err := m.firewallCounters(ctx, FirewallRules{})
	if err != nil || !strings.Contains(s.nft, "chain pbr_select {") {
		return nil, false
	}
	var result []PathStatus
	for _, p := range paths {
		counter, ok := counts[p.counter()]
		if !ok || !strings.Contains(s.nft, "counter name \""+p.counter()+"\"") {
			return nil, false
		}
		status := PathStatus{Priority: p.Priority, Mark: fmt.Sprintf("0x%08x", p.mark()), Selected: "direct", Packets: counter.Packets}
		for _, slot := range pathSlots {
			if slot.family != p.family() || slot.mark != p.mark() {
				continue
			}
			live := s.live[slot]
			if !live.rule || slot.mark == pbrRequire && !live.guard || s.owner.Slots[slot.key()] != (pathHop{m.ipv6Device(), p.Gateway}) {
				return nil, false
			}
			status.Table = slot.table
			status.Selected = p.Fallback
			if live.route {
				status.Selected = "alternate"
			}
		}
		result = append(result, status)
	}
	return result, true
}
