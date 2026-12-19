package resolver

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"
)

const MaxListBytes = 128 << 10
const MaxDomains = 4096

// Scopes are source prefixes, never guessed device names. An empty set
// applies the lists to the entire managed LAN.
type Filter struct {
	Allow  []string `json:"allow"`
	Block  []string `json:"block"`
	Scopes []string `json:"scopes"`
}

type policy struct {
	allow, block map[string]bool
	scopes       []netip.Prefix
}

func index(names []string) (map[string]bool, bool) {
	if len(names) > MaxDomains {
		return nil, false
	}
	bytes := 0
	m := make(map[string]bool, len(names))
	for _, name := range names {
		bytes += len(name) + 1
		if bytes > MaxListBytes || !validHostname(name) || m[name] {
			return nil, false
		}
		m[name] = true
	}
	return m, true
}

func (f *Filter) compile() (*policy, bool) {
	if f == nil {
		return nil, true
	}
	if len(f.Scopes) > 32 || len(f.Block) == 0 {
		return nil, false
	}
	allow, ok := index(f.Allow)
	if !ok {
		return nil, false
	}
	block, ok := index(f.Block)
	if !ok {
		return nil, false
	}
	p := &policy{allow: allow, block: block}
	for _, cidr := range f.Scopes {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || prefix.Bits() == 0 || prefix.Masked().String() != cidr || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().Is4In6() {
			return nil, false
		}
		p.scopes = append(p.scopes, prefix)
	}
	return p, true
}

func ParseList(raw string) ([]string, bool) {
	if len(raw) > MaxListBytes {
		return nil, false
	}
	var names []string
	for _, line := range strings.Split(raw, "\n") {
		name := strings.ToLower(strings.TrimSpace(line))
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		names = append(names, strings.TrimSuffix(name, "."))
		if len(names) > MaxDomains {
			return nil, false
		}
	}
	_, ok := index(names)
	return names, ok && len(names) > 0
}

func matches(list map[string]bool, name string) bool {
	for name != "" {
		if list[name] {
			return true
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return false
}

func (p *policy) deny(client netip.Addr, name string) bool {
	if p == nil {
		return false
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if matches(p.allow, name) || !matches(p.block, name) {
		return false
	}
	if len(p.scopes) == 0 || !client.IsValid() {
		return true
	}
	for _, scope := range p.scopes {
		if scope.Contains(client) {
			return true
		}
	}
	return false
}

func refused(q dnsmessage.Message) ([]byte, string) {
	response := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RecursionAvailable: true, RCode: dnsmessage.RCodeRefused}, Questions: q.Questions}
	wire, _ := response.Pack()
	return wire, "blocked"
}

type counters struct {
	mu                 sync.Mutex
	blocked, forwarded uint64
}

func (c *counters) report(result string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch result {
	case "blocked":
		c.blocked++
	case "primary", "secondary":
		c.forwarded++
	}
	_ = notify(fmt.Sprintf("STATUS=%s %d %d", result, c.blocked, c.forwarded))
}
