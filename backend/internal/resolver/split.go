package resolver

import (
	"encoding/binary"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// A rule owns its suffix even for clients outside its permitted segment.
// Matching a more specific suffix never falls back to a broader one.
type Rule struct {
	Suffix   string `json:"suffix"`
	Server   string `json:"server"`
	Segment  string `json:"segment,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

func within(name, suffix string) bool { return name == suffix || strings.HasSuffix(name, "."+suffix) }

func (p Profile) Segmented() bool {
	if p.Filter != nil && len(p.Filter.Scopes) > 0 {
		return true
	}
	for _, r := range p.Rules {
		if r.Segment != "" {
			return true
		}
	}
	return false
}

func (p Profile) validRules() bool {
	if len(p.Rules) > 16 {
		return false
	}
	for i, r := range p.Rules {
		if !validHostname(r.Suffix) || !numeric(r.Server) || within(r.Suffix, "home.arpa") || within(r.Suffix, "local") || within(r.Suffix, "arpa") {
			return false
		}
		if p.Transport == "dot" || p.Transport == "doh" {
			if !validHostname(r.Hostname) {
				return false
			}
		} else if r.Hostname != "" {
			return false
		}
		if r.Segment != "" {
			prefix, err := netip.ParsePrefix(r.Segment)
			if err != nil || prefix.Bits() == 0 || prefix.Masked().String() != r.Segment || prefix.Addr().Is4In6() || !prefix.Addr().IsGlobalUnicast() {
				return false
			}
		}
		for _, prev := range p.Rules[:i] {
			if prev.Suffix == r.Suffix && prev.Segment == r.Segment {
				return false
			}
		}
	}
	return true
}

func (p Profile) selectRule(name string, client netip.Addr) (*Rule, bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if within(name, "home.arpa") || within(name, "local") || within(name, "localhost") {
		return nil, true
	}
	best, bits := 0, -1
	var chosen *Rule
	for i, r := range p.Rules {
		if !within(name, r.Suffix) || len(r.Suffix) < best {
			continue
		}
		if r.Segment != "" && !client.IsValid() {
			return nil, true
		}
		if len(r.Suffix) > best {
			best = len(r.Suffix)
			bits = -1
			chosen = nil
		}
		width := 0
		if r.Segment != "" {
			prefix := netip.MustParsePrefix(r.Segment)
			if !prefix.Contains(client) {
				continue
			}
			width = prefix.Bits()
		}
		if width > bits {
			bits = width
			chosen = &p.Rules[i]
		}
	}
	if chosen != nil {
		return chosen, false
	}
	if best != 0 {
		return nil, true
	}
	for _, suffix := range []string{"lan", "corp", "internal", "intranet", "home", "private", "localdomain"} {
		if within(name, suffix) {
			return nil, true
		}
	}
	return nil, false
}

// dnsmasq strips client-supplied ECS and adds the actual peer only on
// loopback. Never copy client metadata, cookies or padding to an upstream.
func stripOptions(q *dnsmessage.Message) netip.Addr {
	var client netip.Addr
	for _, resource := range q.Additionals {
		opt, ok := resource.Body.(*dnsmessage.OPTResource)
		if !ok {
			return netip.Addr{}
		}
		for _, item := range opt.Options {
			if item.Code != 8 || len(item.Data) < 4 {
				continue
			}
			family := binary.BigEndian.Uint16(item.Data)
			if (family == 1 && item.Data[2] == 32 && len(item.Data) == 8) || (family == 2 && item.Data[2] == 128 && len(item.Data) == 20) {
				client, _ = netip.AddrFromSlice(item.Data[4:])
			}
		}
		opt.Options = nil
	}
	return client
}
