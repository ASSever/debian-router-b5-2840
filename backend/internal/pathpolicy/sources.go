package pathpolicy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A source key is the ingress zone and its observed, canonical unicast MAC.
// Membership survives lease churn. A reservation alone is never evidence.
type SourceGroup struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

type Observation struct {
	Key    string `json:"key"`
	IP     string `json:"ip"`
	Origin string `json:"origin"`
	Seen   int64  `json:"seen"`
	Until  int64  `json:"until"`
}

type SourceMap struct {
	Generation   uint32        `json:"generation"`
	Ingress      string        `json:"ingress"`
	At           int64         `json:"at"`
	Complete     bool          `json:"complete"`
	Groups       []SourceGroup `json:"groups"`
	Observations []Observation `json:"observations"`
}

type Membership struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Active   []string `json:"active"`
	Inactive []string `json:"inactive"`
}

type SourceView struct {
	Generation uint32       `json:"generation"`
	State      string       `json:"state"`
	Binding    *Observation `json:"binding,omitempty"`
	Groups     []Membership `json:"groups"`
	Matches    []string     `json:"matches"`
}

func sourceKey(key string) bool {
	zone, mac, ok := strings.Cut(key, "/")
	return ok && device.MatchString(zone) && validMAC(mac)
}

func selector(v string) bool {
	return strings.HasPrefix(v, "group:") || strings.HasPrefix(v, "device:")
}

func (o Observation) valid(at int64) bool {
	if !sourceKey(o.Key) || !address(o.IP) || !netip.MustParseAddr(o.IP).IsGlobalUnicast() ||
		o.Seen <= 0 || o.Seen > at || o.Until <= o.Seen || o.Until > 1<<53-1 {
		return false
	}
	switch o.Origin {
	case "dhcp", "reserved-dhcp", "arp":
		return netip.MustParseAddr(o.IP).Is4()
	case "ndp":
		return netip.MustParseAddr(o.IP).Is6()
	}
	return false
}

func (m SourceMap) validate() string {
	if !device.MatchString(m.Ingress) || m.Generation == 0 || m.At <= 0 || m.At > 1<<53-1 || m.Groups == nil || m.Observations == nil {
		return "invalid_sources"
	}
	if len(m.Groups) > 64 || len(m.Observations) > 256 {
		return "source_limit"
	}
	ids := map[string]bool{}
	total := 0
	for _, g := range m.Groups {
		total += len(g.Members)
		if !id.MatchString(g.ID) || ids[g.ID] || g.Members == nil || total > 512 || g.Name == "" ||
			strings.TrimSpace(g.Name) != g.Name || utf8.RuneCountInString(g.Name) > 64 ||
			strings.IndexFunc(g.Name, func(r rune) bool { return !unicode.IsPrint(r) }) != -1 {
			return "invalid_group"
		}
		ids[g.ID] = true
		members := map[string]bool{}
		for _, key := range g.Members {
			if !sourceKey(key) || members[key] {
				return "invalid_member"
			}
			members[key] = true
		}
	}
	for _, o := range m.Observations {
		if !o.valid(m.At) {
			return "invalid_observation"
		}
	}
	return ""
}

func (s Snapshot) validateSources() string {
	m := s.Sources
	if m != nil {
		if why := m.validate(); why != "" {
			return why
		}
	}
	for _, r := range s.Rules {
		if !selector(r.Source) {
			continue
		}
		if m == nil || r.Zone != "lan" || r.MAC != "" {
			return "invalid_selector"
		}
		if key, ok := strings.CutPrefix(r.Source, "device:"); ok {
			if !sourceKey(key) {
				return "invalid_selector"
			}
		} else if !slices.ContainsFunc(m.Groups, func(g SourceGroup) bool { return "group:"+g.ID == r.Source }) {
			return "missing_group"
		}
	}
	return ""
}

// Resolve a whole generation before exposing any match. An ambiguous address
// in the same ingress zone cannot grant either claimant a path.
func (m SourceMap) current() (map[string]Observation, map[string]bool) {
	live := map[string]Observation{}
	conflict := map[string]bool{}
	if !m.Complete {
		return live, conflict
	}
	for _, o := range m.Observations {
		if !strings.HasPrefix(o.Key, m.Ingress+"/") || o.Until <= m.At || m.At-o.Seen >= 60 {
			continue
		}
		o.Until = min(o.Until, o.Seen+60)
		if _, ok := live[o.IP]; ok || conflict[o.IP] {
			delete(live, o.IP)
			conflict[o.IP] = true
			continue
		}
		live[o.IP] = o
	}
	return live, conflict
}

func (m SourceMap) preview(p Packet) *SourceView {
	live, conflict := m.current()
	active := map[string]bool{}
	for _, o := range live {
		active[o.Key] = true
	}
	v := &SourceView{Generation: m.Generation, Groups: []Membership{}, Matches: []string{}}
	for _, g := range m.Groups {
		row := Membership{g.ID, g.Name, []string{}, []string{}}
		for _, key := range g.Members {
			if active[key] {
				row.Active = append(row.Active, key)
			} else {
				row.Inactive = append(row.Inactive, key)
			}
		}
		v.Groups = append(v.Groups, row)
	}
	o, ok := live[p.Source]
	switch {
	case !m.Complete:
		v.State = "sources_unavailable"
	case conflict[p.Source]:
		v.State = "source_conflict"
	case !ok:
		v.State = "unknown_source"
	case o.Key != m.Ingress+"/"+p.MAC:
		v.State = "source_mismatch"
	default:
		v.State = "observed"
		v.Binding = &o
	}
	return v
}

func (v *SourceView) includes(source string) bool {
	if v == nil || v.Binding == nil {
		return false
	}
	if source == "device:"+v.Binding.Key {
		return true
	}
	for _, g := range v.Groups {
		if source == "group:"+g.ID {
			return slices.Contains(g.Active, v.Binding.Key)
		}
	}
	return false
}

// SourceBatch renders a single nft transaction, never executes it. The
// isolated owner supplies the default-deny hook and exact set types. Only
// unconditional LAN direct/block decisions are representable by these sets.
func (s Snapshot) SourceBatch(now int64) (string, error) {
	return s.batch(now, false)
}

// DomainBatch adds the exact destination to each tuple and limits its
// lifetime by the resolver evidence for that particular client.
func (s Snapshot) DomainBatch(now int64) (string, error) {
	return s.batch(now, true)
}

func (s Snapshot) batch(now int64, domains bool) (string, error) {
	m := s.Sources
	if m == nil || s.Packet.Zone != "lan" || m.At > now || now-m.At > 5 || len(s.Occupied) != 0 {
		return "", fmt.Errorf("invalid_source_generation")
	}
	if (s.DNS != nil) != domains {
		return "", fmt.Errorf("batch_type_mismatch")
	}
	if domains && (len(s.DNS.Targets) == 0 || len(s.DNS.Targets)*len(m.Observations) > 256) {
		return "", fmt.Errorf("domain_batch_limit")
	}
	fresh := *m
	fresh.At = now
	s.Sources = &fresh
	targets, reason := s.validate()
	if reason != "" {
		return "", fmt.Errorf("invalid_source_plan: %s", reason)
	}
	index, reason := s.indexDNS()
	if reason != "" {
		return "", fmt.Errorf("invalid_source_plan: %s", reason)
	}
	for _, r := range s.Rules {
		kind := targets[r.Profile].Kind
		if r.Zone != "lan" || !domains && r.Destination != "*" || r.Protocol != "any" || r.Port != 0 || kind != Direct && kind != Block {
			return "", fmt.Errorf("unsupported_source_plan")
		}
	}
	var b strings.Builder
	table := "b5_sources"
	if domains {
		table = "b5_domains"
	}
	fmt.Fprintf(&b, "flush set inet %s allow4\nflush set inet %s allow6\n", table, table)
	// A late writer must fail the whole transaction, even if it already
	// queued both flushes. The owner initializes the marker to zero.
	fmt.Fprintf(&b, "delete element inet %s generation { %d }\n", table, m.Generation-1)
	fmt.Fprintf(&b, "add element inet %s generation { %d }\n", table, m.Generation)
	live, _ := fresh.current()
	for _, o := range m.Observations {
		binding, ok := live[o.IP]
		if !ok || binding.Key != o.Key || binding.Seen != o.Seen || o.Until <= now || binding.Until-now <= 1 {
			continue
		}
		_, mac, _ := strings.Cut(o.Key, "/")
		// Source-only plans have no destination conditions. One
		// representative address per family suffices in that mode.
		family, dests := "4", []string{"198.51.100.1"}
		if strings.Contains(o.IP, ":") {
			family, dests = "6", []string{"2001:db8::1"}
		}
		if domains {
			dests = s.DNS.Targets
		} else {
			s.Local = nil
		}
		for _, dest := range dests {
			if strings.Contains(o.IP, ":") != strings.Contains(dest, ":") {
				continue
			}
			s.Packet = Packet{"lan", o.IP, mac, dest, "tcp", 1}
			d := s.decide(targets, index)
			if d.Path != Direct {
				continue
			}
			until := binding.Until
			tuple := o.IP
			if domains {
				tuple += " . " + dest
				if d.Domain != nil {
					until = min(until, d.Domain.Until)
				}
			}
			if until-now > 1 {
				fmt.Fprintf(&b, "add element inet %s allow%s { %q . %s . %s timeout %ds }\n", table, family, m.Ingress, mac, tuple, until-now-1)
			}
		}
	}
	return b.String(), nil
}
