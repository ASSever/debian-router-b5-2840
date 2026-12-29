package pathpolicy

import (
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/idna"
)

// DNSContext is supplied by the observer of a managed resolver. Never
// attribute a shared upstream cache entry to a particular LAN client.
type DNSContext struct {
	Mode     string     `json:"mode"`
	Complete bool       `json:"complete"`
	Replies  []DNSReply `json:"replies"`
	Targets  []string   `json:"targets,omitempty"`
}

// Wire has the actual DNS message, without the TCP length. Key, transaction
// and question describe the corresponding client query, not upstream ECS.
type DNSReply struct {
	Key  string `json:"key"`
	Seen int64  `json:"seen"`
	ID   uint16 `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	Wire []byte `json:"wire"`
}

type DomainView struct {
	State string   `json:"state"`
	Names []string `json:"names"`
	Chain []string `json:"chain,omitempty"`
	Until int64    `json:"until,omitempty"`
}

type answerKey struct{ client, name, kind string }
type answer struct {
	seen, until int64
	uncertain   bool
	chain       []string
	addresses   []string
}
type dnsIndex map[answerKey]answer

func canonicalDomain(name string) string {
	if name == "" || len(name) > 1024 {
		return ""
	}
	ascii, err := idna.Lookup.ToASCII(name)
	ascii = strings.TrimSuffix(strings.ToLower(ascii), ".")
	if err != nil || !hostname(ascii) {
		return ""
	}
	return ascii
}

func domainPattern(v string) string {
	raw, suffix := strings.CutPrefix(v, "*.")
	name := canonicalDomain(raw)
	if suffix && name != "" {
		return "*." + name
	}
	return name
}

func (r Rule) domain() bool {
	return r.Zone == "lan" && r.Destination != "*" && !address(r.Destination) && !prefix(r.Destination)
}

// Only the answer chain rooted at the echoed question contributes. Neither
// additional glue nor an unrelated RR in the answer is an address grant.
func (r DNSReply) decode(at int64) (answerKey, answer, bool) {
	k := answerKey{r.Key, canonicalDomain(r.Name), r.Type}
	var msg dnsmessage.Message
	a := answer{seen: r.Seen, until: r.Seen + 300}
	if k.name == "" || !sourceKey(k.client) || r.Seen <= 0 || r.Seen > at || len(r.Wire) > 4096 ||
		msg.Unpack(r.Wire) != nil || msg.ID != r.ID || !msg.Response || msg.Truncated || msg.OpCode != 0 ||
		len(msg.Questions) != 1 || len(msg.Answers) > 64 {
		return k, a, false
	}
	q := msg.Questions[0]
	if q.Class != dnsmessage.ClassINET || canonicalDomain(q.Name.String()) != k.name ||
		!(k.kind == "A" && q.Type == dnsmessage.TypeA || k.kind == "AAAA" && q.Type == dnsmessage.TypeAAAA) {
		return k, a, false
	}
	if msg.RCode != dnsmessage.RCodeSuccess {
		return k, a, msg.RCode == dnsmessage.RCodeNameError || msg.RCode == dnsmessage.RCodeServerFailure || msg.RCode == dnsmessage.RCodeRefused
	}
	for current := k.name; current != ""; {
		if len(a.chain) >= 9 || slices.Contains(a.chain, current) {
			return k, a, false
		}
		a.chain = append(a.chain, current)
		next := ""
		for _, rr := range msg.Answers {
			if rr.Header.Class != dnsmessage.ClassINET || canonicalDomain(rr.Header.Name.String()) != current {
				continue
			}
			if rr.Header.Type != q.Type && rr.Header.Type != dnsmessage.TypeCNAME {
				continue
			}
			a.until = min(a.until, a.seen+int64(rr.Header.TTL))
			var ip netip.Addr
			switch body := rr.Body.(type) {
			case *dnsmessage.CNAMEResource:
				if next != "" {
					return k, a, false
				}
				next = canonicalDomain(body.CNAME.String())
				if next == "" {
					return k, a, false
				}
				continue
			case *dnsmessage.AResource:
				ip = netip.AddrFrom4(body.A)
			case *dnsmessage.AAAAResource:
				ip = netip.AddrFrom16(body.AAAA)
			default:
				return k, a, false
			}
			if !ip.IsGlobalUnicast() || ip.Is4In6() {
				return k, a, false
			}
			a.addresses = append(a.addresses, ip.String())
		}
		if next != "" && len(a.addresses) > 0 {
			return k, a, false
		}
		current = next
	}
	return k, a, true
}

func (s Snapshot) indexDNS() (dnsIndex, string) {
	m := s.DNS
	if m == nil {
		for _, r := range s.Rules {
			if r.domain() {
				return nil, "missing_dns"
			}
		}
		return nil, ""
	}
	if s.Sources == nil || s.Packet.Zone != "lan" || m.Replies == nil || len(m.Replies) > 64 || len(m.Targets) > 16 {
		return nil, "invalid_dns"
	}
	switch m.Mode {
	case "managed", "literal", "external", "unknown":
	default:
		return nil, "invalid_dns"
	}
	for i, dst := range m.Targets {
		if !address(dst) || !netip.MustParseAddr(dst).IsGlobalUnicast() || slices.Contains(m.Targets[:i], dst) {
			return nil, "invalid_dns_target"
		}
	}
	index := dnsIndex{}
	for _, r := range m.Replies {
		k, a, ok := r.decode(s.Sources.At)
		if !ok {
			return nil, "invalid_dns_answer"
		}
		if old, ok := index[k]; ok && a.seen <= old.seen {
			// If order cannot be proved, withdraw this client's derived
			// admissions instead of leaving an old permit installed.
			a = answer{seen: old.seen, uncertain: true}
		}
		// A newer NODATA, failure or zero TTL retires the previous grant too.
		index[k] = a
	}
	return index, ""
}

func (s Snapshot) domainView(index dnsIndex, source *SourceView) *DomainView {
	v := &DomainView{State: "unknown_destination", Names: []string{}}
	if s.DNS.Mode != "managed" || !s.DNS.Complete || source == nil || source.Binding == nil {
		return v
	}
	for k, a := range index {
		if k.client != source.Binding.Key {
			continue
		}
		if a.uncertain {
			return &DomainView{State: "dns_order", Names: []string{}}
		}
		if a.until <= s.Sources.At || !slices.Contains(a.addresses, s.Packet.Destination) {
			continue
		}
		v.Names = append(v.Names, k.name)
		v.Chain = a.chain
		v.Until = a.until
	}
	switch len(v.Names) {
	case 0:
	case 1:
		v.State = "managed"
	default:
		// Even identical current decisions may diverge after a rule change.
		slices.Sort(v.Names)
		v.State = "ambiguous_destination"
		v.Chain = nil
		v.Until = 0
	}
	return v
}

// A CNAME may restrict the original query but cannot independently
// authorize it. An unknown destination overrides a generic fallback only
// for sources and protocols actually subject to a domain rule.
func (s Snapshot) bindDomains(rules []Rule, targets map[string]Profile, d *Decision, index dnsIndex) string {
	if s.DNS == nil {
		return ""
	}
	reason := ""
	for i, r := range rules {
		if !r.domain() {
			continue
		}
		pattern := domainPattern(r.Destination)
		r.Destination = "*"
		if r.excludes(s.Packet, d.Source) != "" {
			continue
		}
		if d.Domain == nil {
			d.Domain = s.domainView(index, d.Source)
		}
		if d.Domain.State != "managed" {
			reason = d.Domain.State
			continue
		}
		if matches(pattern, d.Domain.Names[0]) || targets[r.Profile].Kind == Block && slices.ContainsFunc(d.Domain.Chain, func(name string) bool { return matches(pattern, name) }) {
			rules[i].Destination = s.Packet.Destination
		}
	}
	return reason
}
