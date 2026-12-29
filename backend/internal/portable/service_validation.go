package portable

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

func ordered[T any, K cmp.Ordered](rows []T, key func(T) K) []T {
	out := slices.Clone(rows)
	slices.SortFunc(out, func(a, b T) int { return cmp.Compare(key(a), key(b)) })
	return out
}

func (s *Services) canonical() *Services {
	if s == nil {
		return nil
	}
	out := *s
	out.Units = ordered(s.Units, func(v UnitPolicy) string { return v.ID })
	out.Dependencies = ordered(s.Dependencies, func(v Dependency) string { return v.ID })
	out.DDNS = ordered(s.DDNS, func(v DDNSProfile) string { return v.ID })
	out.MQTT = ordered(s.MQTT, func(v MQTTProfile) string { return v.ID })
	out.Monitoring = ordered(s.Monitoring, func(v MonitorProfile) string { return v.ID })
	out.Transport.Servers = ordered(s.Transport.Servers, func(v TransportServer) int { return v.ID })
	return &out
}

func member(v, values string) bool { return slices.Contains(strings.Fields(values), v) }
func unique[T comparable](set map[T]bool, v T) bool {
	if set[v] {
		return false
	}
	set[v] = true
	return true
}

var hostName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
var tzName = regexp.MustCompile("^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$")
var domainName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$")
var aliasID = regexp.MustCompile("^[a-z]+-[0-9]{1,5}$")

func (s Services) validate(catalog bool) error {
	var first error
	s.checkServices(catalog, func(key string) {
		if first == nil {
			first = issue("sections.services."+key, "invalid_settings")
		}
	})
	return first
}

// Report independent service profiles in source order. The existing
// single-error API still returns the first failure.
func (s Services) checkServices(catalog bool, bad func(string)) {
	if !hostName.MatchString(s.System.Hostname) {
		bad("system.hostname")
	}
	if len(s.System.Timezone) > 128 || !tzName.MatchString(s.System.Timezone) {
		bad("system.timezone")
	}
	const cert = "absent local-reissue installed-reissue external-reissue"
	p := s.Panel
	if p.Idle < 1 || p.Absolute > 0 && p.Idle > p.Absolute {
		bad("panel.idle_minutes")
	}
	if p.Absolute < 1 || p.Absolute > 720 {
		bad("panel.absolute_minutes")
	}
	if !member(p.TLS, cert) {
		bad("panel.tls")
	}
	if !member(p.LAN, cert) {
		bad("panel.tls_lan")
	}
	b := s.Schedule
	if b.Hours < 1 || b.Hours > 720 {
		bad("schedule.hours")
	}
	if b.Keep < 1 || b.Keep > 64 {
		bad("schedule.keep")
	}
	if b.MiB < 1 || b.MiB > 4096 {
		bad("schedule.mib")
	}
	if b.Recipient != "backup-recipient" && (b.Enabled || b.Recipient != "") {
		bad("schedule.recipient_ref")
	}
	ids := map[string]bool{}
	for i, u := range s.Units {
		if !unique(ids, u.ID) || !member(u.ID, "api agent ddns failover lan-dns management metrics monitor mqtt network pppoe proxy recovery ssh zapret") || !member(u.Mode, "enabled enabled-runtime disabled static masked masked-runtime indirect generated transient alias linked linked-runtime missing") {
			bad(fmt.Sprintf("units[%d]", i))
		}
	}
	if len(ids) == 0 {
		bad("units")
	}
	if !s.dependenciesValid(catalog) {
		bad("dependencies")
	}
	if !member(s.Zapret.Profile, "builtin alt11 alt11-tcp") || s.Zapret.Profile == "builtin" && len(s.Zapret.Exclude) > 0 {
		bad("zapret")
	}
	hosts := map[string]bool{}
	for i, h := range s.Zapret.Exclude {
		if !domainName.MatchString(strings.TrimPrefix(h, "^")) || !unique(hosts, h) {
			bad(fmt.Sprintf("zapret.exclude[%d]", i))
		}
	}
	if w := s.WiFi; w != nil && (w.Identity != "wifi" || w.Channel < 1 || w.Channel > 233 || !member(w.Security, "wpa2 wpa3")) {
		bad("wifi")
	}
	if s.SQMPreset != nil && !s.SQMPreset.Valid() {
		bad("sqm_preset")
	}
	if s.SQM != nil && !s.SQM.Valid() {
		bad("sqm")
	}
	if !s.Transport.valid(catalog, s.Recovery) {
		bad("transport")
	}
	if !s.VPN.valid() {
		bad("vpn")
	}
	ids = map[string]bool{}
	for i, d := range s.DDNS {
		if !unique(ids, d.ID) || !d.valid() {
			bad(fmt.Sprintf("ddns[%d]", i))
		}
	}
	ids = map[string]bool{}
	for i, m := range s.MQTT {
		if !member(m.ID, "manual panel") || !unique(ids, m.ID) || m.Account != "mqtt-"+m.ID || !member(m.Protocol, "mqtt mqtts") || m.Port == 0 || m.Interval < 5 || m.Interval > 3600 {
			bad(fmt.Sprintf("mqtt[%d]", i))
		}
	}
	ids = map[string]bool{}
	for i, m := range s.Monitoring {
		if !member(m.ID, "manual panel builtin") || !unique(ids, m.ID) || !m.valid() {
			bad(fmt.Sprintf("monitoring[%d]", i))
		}
	}
	if len(ids) == 0 || ids["builtin"] && len(ids) != 1 {
		bad("monitoring")
	}
	if p := s.Failover; p != nil {
		prefix, e := netip.ParsePrefix(p.Prefix)
		addr, _ := netip.ParseAddr(p.Address)
		target, _ := netip.ParseAddr(p.Target)
		if e != nil || p.Endpoint != "failover" || p.Interval < 1 || p.Interval > 60 || p.LAN != "lan" || p.WAN != "wan" || !addr.Is4() || !target.Is4() || !prefix.Contains(addr) || prefix.Contains(target) || prefix != prefix.Masked() || prefix.Bits() < 8 {
			bad("failover")
		}
	}
}

func (s Services) dependenciesValid(catalog bool) bool {
	want := map[string]string{"admin": "local-only", "ssh": "local-only", "permissions": "never", "sessions": "never", "schedule": "confirm-recipient", "tls": "reissue", "wifi": "reenter", "wireguard-peer-export": "reissue"}
	if catalog {
		want["subscription"] = "separate"
	}
	if s.VPN.Server != nil {
		want["wg-server"] = "separate"
	}
	if s.VPN.Client != nil {
		want["wg-client"] = "separate"
	}
	if s.Transport.Base == "external" || s.Transport.Active == "external" {
		want["external-proxy"] = "reenter"
	}
	for _, p := range s.DDNS {
		switch {
		case p.ID == "manual":
			want["manual-ddns"] = "reenter"
		case p.Enabled:
			want["ddns"] = "separate"
		default:
			want["disabled-ddns"] = "reenter"
		}
	}
	for _, p := range s.MQTT {
		switch {
		case p.ID == "manual":
			want["manual-mqtt"] = "reenter"
		case p.Enabled:
			want["mqtt"] = "separate"
		default:
			want["mqtt"] = "reenter"
		}
	}
	ppp := false
	for _, d := range s.Dependencies {
		if d.ID == "pppoe" && !ppp && d.Policy == "separate" {
			ppp = true
			continue
		}
		if d.Policy == "" || want[d.ID] != d.Policy {
			return false
		}
		delete(want, d.ID)
	}
	return len(want) == 0
}

func (d DDNSProfile) valid() bool {
	if d.Account != "ddns-"+d.ID || !member(d.Type, "A AAAA") || !member(d.Address, "interface url-ref") || !member(d.Port, "wan lan management wan-vlan pppoe external") || !domainName.MatchString(d.Record) || !strings.Contains(d.Record, ".") || d.Interval < 5 || d.Interval > 3600 {
		return false
	}
	if d.ID == "manual" {
		if d.Provider != "manual" {
			return false
		}
		return true
	}
	if !aliasID.MatchString(d.ID) || !strings.HasPrefix(d.ID, "profile-") || !member(d.Provider, "dyndns2 dual") || d.Interval < 60 || d.Provider == "dyndns2" && (d.Type != "A" || d.Interval < 300) {
		return false
	}
	return true
}

func (m MonitorProfile) valid() bool {
	cfg := monitor.Config{IntervalSeconds: m.Interval, TimeoutSeconds: m.Timeout, DNSServer: m.DNS}
	for _, t := range m.Targets {
		if !aliasID.MatchString(t.ID) || !strings.HasPrefix(t.ID, "target-") {
			return false
		}
		cfg.Targets = append(cfg.Targets, monitor.Target{Name: t.ID, Kind: t.Kind, Path: t.Path, Address: t.Address, TLSName: t.TLS, Query: t.Query})
	}
	data, err := json.Marshal(cfg)
	return err == nil && monitor.ValidateBackup(data) == nil
}

func (t Transport) valid(catalog bool, recovery *RecoveryProbe) bool {
	if !member(t.Base, "absent direct external") || !member(t.Active, "absent direct external derived") || (t.Active == "derived") != (t.Routing != nil) || !catalog && len(t.Servers)+len(t.Sources) != 0 {
		return false
	}
	feeds := map[string]bool{}
	for _, f := range t.Sources {
		if !aliasID.MatchString(f.ID) || !strings.HasPrefix(f.ID, "feed-") || !unique(feeds, f.ID) || f.Interval < 0 {
			return false
		}
	}
	servers := map[int]bool{}
	for _, e := range t.Servers {
		if e.ID < 1 || e.ID > maxExactInteger || !unique(servers, e.ID) || e.Port == 0 || !member(e.Protocol, "vless hysteria2") {
			return false
		}
	}
	targets := map[string]bool{"block": true, "direct": true}
	if p := t.Routing; p != nil {
		if len(p.Groups) > 8 || len(p.Rules) > 32 {
			return false
		}
		for _, g := range p.Groups {
			if !aliasID.MatchString(g.ID) || !strings.HasPrefix(g.ID, "group-") || !unique(targets, g.ID) || len(g.Members) > 16 || !slices.Contains(g.Members, g.Selected) {
				return false
			}
			seen := map[int]bool{}
			for _, id := range g.Members {
				if !servers[id] || !unique(seen, id) {
					return false
				}
			}
		}
		if !targets[p.Default] {
			return false
		}
		for _, r := range p.Rules {
			if !targets[r.Target] || r.Network != "" && !member(r.Network, "tcp udp") || !member(r.Match, "exact suffix cidr") {
				return false
			}
			if r.Source != "" {
				if _, e := netip.ParsePrefix(r.Source); e != nil {
					if _, e = netip.ParseAddr(r.Source); e != nil {
						return false
					}
				}
			}
			if r.Match == "cidr" {
				if _, e := netip.ParsePrefix(r.Domain); e != nil {
					return false
				}
			} else if !domainName.MatchString(r.Domain) {
				return false
			}
		}
	}
	if r := recovery; r != nil && (r.Endpoint != "recovery" || r.Interval < 1 || r.Interval > 300 || r.Status < 200 || r.Status > 299 || r.Group != "external" && (!targets[r.Group] || !strings.HasPrefix(r.Group, "group-"))) {
		return false
	}
	return true
}

func (v Tunnels) valid() bool {
	if s := v.Server; s != nil {
		_, e := netip.ParsePrefix(s.Address)
		ep, err := netip.ParseAddrPort(s.Endpoint)
		if e != nil || err != nil || ep.Port() == 0 || s.Account != "wg-server" {
			return false
		}
		ids := map[string]bool{}
		for _, p := range s.Peers {
			_, err := netip.ParsePrefix(p.Allowed)
			_, e := netip.ParseAddr(p.Target)
			if err != nil || e != nil || !member(p.Zone, "lan wan") || !aliasID.MatchString(p.ID) || !strings.HasPrefix(p.ID, "peer-") || !unique(ids, p.ID) {
				return false
			}
		}
	}
	return v.Client == nil || v.Client.valid()
}

func (c VPNClient) valid() bool {
	if c.Account != "wg-client" {
		return false
	}
	ep, err := netip.ParseAddrPort(c.Endpoint)
	if err != nil {
		return false
	}
	p := vpn.ClientProfile{
		Selected: vpn.Selection{MAC: c.MAC, Mode: c.Mode},
		Endpoint: ep, Keepalive: c.Keepalive, Allowed: c.Allowed,
	}
	// Empty optional fields remain unset. Invalid text must not be
	// silently converted to an omitted address.
	for _, field := range []struct {
		addr  *netip.Addr
		value string
	}{
		{&p.Selected.IPv4, c.IPv4}, {&p.Selected.IPv6, c.IPv6},
		{&p.Tunnel4, c.Tunnel4}, {&p.Tunnel6, c.Tunnel6}, {&p.DNS, c.DNS},
	} {
		if field.addr.UnmarshalText([]byte(field.value)) != nil {
			return false
		}
	}
	return p.Valid()
}

var macAddress = regexp.MustCompile("^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
