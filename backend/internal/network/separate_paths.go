package network

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

// SeparateBatch only renders an atomic transaction. It requires a dedicated
// forwarding namespace. No host configuration or key material is consumed.
func SeparateBatch(s pathpolicy.Snapshot) (string, error) {
	body, err := s.PairBatch()
	if err != nil {
		return "", err
	}
	conflict := errors.New("pair_topology_mismatch")
	init, e := os.Stat("/proc/1/ns/net")
	own, err := os.Stat("/proc/self/ns/net")
	if e != nil || err != nil || os.SameFile(init, own) {
		return "", conflict
	}
	tables, e := tunRun(nil, nftPath, "list", "tables")
	if e != nil {
		return "", conflict
	}
	if s.Pair.Generation == 1 {
		if strings.TrimSpace(tables) != "" {
			return "", conflict
		}
		for _, name := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
			flag, err := os.ReadFile("/proc/sys/net/" + name)
			if err != nil || strings.TrimSpace(string(flag)) != "0" {
				return "", conflict
			}
		}
	} else if strings.TrimSpace(tables) != "table inet b5_pair" {
		return "", conflict
	}
	raw, e := tunIP("-j", "-d", "link", "show")
	var links []struct {
		Name      string   `json:"ifname"`
		Master    string   `json:"master"`
		Flags     []string `json:"flags"`
		Index     int      `json:"ifindex"`
		Namespace *int     `json:"link_netnsid"`
		Info      struct {
			Kind  string `json:"info_kind"`
			Slave struct {
				Isolated bool `json:"isolated"`
			} `json:"info_slave_data"`
		} `json:"linkinfo"`
	}
	if e != nil || json.Unmarshal([]byte(raw), &links) != nil {
		return "", conflict
	}
	exits := s.Pair.Exits()
	found, ports := 0, 0
	spaces := map[int]bool{}
	for _, x := range exits {
		spaces[x.Namespace] = true
	}
	for _, l := range links {
		if l.Name == "lo" {
			continue
		}
		if !slices.Contains(l.Flags, "UP") {
			return "", conflict
		}
		if l.Master != "" {
			if l.Master != s.Pair.Ingress || l.Info.Kind != "veth" || !l.Info.Slave.Isolated || l.Namespace == nil || spaces[*l.Namespace] {
				return "", conflict
			}
			spaces[*l.Namespace] = true
			ports++
			continue
		}
		if l.Name == s.Pair.Ingress && l.Info.Kind == "bridge" {
			found++
			continue
		}
		for _, x := range exits {
			if l.Name == x.Device && l.Index == x.Index && l.Info.Kind == "veth" && l.Namespace != nil && *l.Namespace == x.Namespace {
				found++
			}
		}
	}
	if found != 4 || ports < 1 || len(links) != found+ports+1 || !pairOwners(s) {
		return "", conflict
	}
	for _, af := range []string{"-4", "-6"} {
		rules, err := tunIP(af, "rule", "show")
		if err != nil {
			return "", conflict
		}
		count := 0
		for _, line := range strings.Split(strings.TrimSpace(rules), "\n") {
			fields := strings.Join(strings.Fields(line), " ")
			switch fields {
			case "0: from all lookup local", "32766: from all lookup main", "32767: from all lookup default":
			default:
				if count >= 2 {
					return "", conflict
				}
				x := exits[count]
				want := fmt.Sprintf("%s: from all fwmark %s iif %s lookup %s", x.Table, x.Mark, s.Pair.Ingress, x.Table)
				if fields != want {
					return "", conflict
				}
				count++
			}
		}
		if count != 2 {
			return "", conflict
		}
		for _, x := range exits {
			route, e := tunIP(af, "-j", "route", "show", "table", x.Table, "default")
			if e != nil || !pairDefault(route, x.Device, x.Table != "main") {
				return "", conflict
			}
		}
	}
	return body, nil
}

// Policy tables must have a single next hop and a less preferred reject.
// Multiple defaults or a broken link invalidate the complete projection.
func pairDefault(raw, device string, policy bool) bool {
	var rows []struct {
		Dst, Type, Dev, Gateway string
		Flags                   []string
		Metric                  int
	}
	if json.Unmarshal([]byte(raw), &rows) != nil {
		return false
	}
	next, reject := -1, -1
	for _, row := range rows {
		if row.Dst != "default" || len(row.Flags) != 0 || row.Metric < 0 {
			return false
		}
		switch row.Type {
		case "", "unicast":
			if row.Dev != device || row.Gateway == "" || next >= 0 {
				return false
			}
			next = row.Metric
		case "unreachable":
			if !policy || reject >= 0 {
				return false
			}
			reject = row.Metric
		default:
			return false
		}
	}
	return next >= 0 && (!policy || next < reject)
}

// The classifier may only hand traffic to the two already protected peers.
// Look up their names locally and use the owning agent's read-only status
// inside each peer, including when a provider was deliberately stopped.
func pairOwners(s pathpolicy.Snapshot) bool {
	p := s.Pair
	raw, err := tunIP("-j", "netns", "list-id")
	var spaces []struct {
		NSID *int
		Name string
	}
	if err != nil || json.Unmarshal([]byte(raw), &spaces) != nil {
		return false
	}
	names := map[int]string{}
	for _, space := range spaces {
		if space.NSID != nil {
			names[*space.NSID] = space.Name
		}
	}
	if names[p.VPN.Namespace] != "b5pair-vpn" || names[p.Proxy.Namespace] != "b5pair-tun" || names[p.Plain.Namespace] != "b5pair-direct" {
		return false
	}
	active := map[string]bool{}
	for _, profile := range s.Profiles {
		active[profile.ID] = profile.Ready
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	var w struct {
		Revision      string
		Kill          string `json:"kill_switch"`
		Stale, Active bool
		Profile       struct {
			Selected struct{ IPv4, IPv6, MAC, Mode string }
			Endpoint netip.AddrPort
		}
	}
	wg, err := tunRun([]byte(`{"action":"client-status"}`), ipBinary, "netns", "exec", "b5pair-vpn", exe, "vpn")
	if err != nil || json.Unmarshal([]byte(wg), &w) != nil || w.Stale || w.Active != active[p.VPN.Profile] ||
		!strings.HasPrefix(w.Revision, p.VPN.Revision+"-guard-") || w.Profile.Endpoint.Addr().String() != p.VPN.Endpoint ||
		w.Active && w.Kill != "tunnel_only" || !w.Active && w.Kill != "blocked" {
		return false
	}
	sel := w.Profile.Selected
	if sel.Mode != "kill" || !pairSource("b5pairwg", sel.MAC, sel.IPv4, sel.IPv6) {
		return false
	}
	var t struct {
		Revision      string
		Shield, Ready bool
	}
	out, err := tunIP("netns", "exec", "b5pair-tun", exe, "transparent", "service", "status")
	if err != nil || json.Unmarshal([]byte(out), &t) != nil || !t.Shield || t.Ready != active[p.Proxy.Profile] || t.Revision != p.Proxy.Revision {
		return false
	}
	g, err := readGrant()
	if err != nil || g.Revision != t.Revision || g.conditional() || !pairSource("b5pairproxy", g.Policy.Dual.MAC, g.Policy.Client.String(), g.Policy.Dual.Client.String()) {
		return false
	}
	plan := tunPlan{Policy: g.Policy}
	if plan.loadOutbound() != nil || plan.Generation != g.Generation || fmt.Sprintf("%x", sha256.Sum256(plan.config)) != g.Fingerprint {
		return false
	}
	var proxy struct{ Outbounds []struct{ Server string } }
	if json.Unmarshal(plan.config, &proxy) != nil || len(proxy.Outbounds) != 1 || proxy.Outbounds[0].Server != p.Proxy.Endpoint {
		return false
	}
	for _, r := range s.Rules {
		if r.Profile == p.Proxy.Profile && r.Destination != g.Policy.Proxy.String() && r.Destination != g.Policy.Dual.Proxy.String() {
			return false
		}
	}
	return true
}

func pairSource(device, mac, ipv4, ipv6 string) bool {
	link, err := net.InterfaceByName(device)
	if err != nil || link.HardwareAddr.String() != mac {
		return false
	}
	addrs, err := link.Addrs()
	if err != nil {
		return false
	}
	families := map[string]bool{}
	for _, addr := range addrs {
		prefix, e := netip.ParsePrefix(addr.String())
		if e != nil {
			return false
		}
		if prefix.Addr().IsGlobalUnicast() {
			families[prefix.Addr().String()] = true
		}
	}
	return len(families) == 2 && families[ipv4] && families[ipv6]
}
