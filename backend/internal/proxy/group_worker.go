package proxy

import (
	"encoding/json"
	"net/netip"
)

// ReserveWorker compiles a private, single-member transport. No alternate
// outbound or resolver can turn transport failure into a plain connection.
func ReserveWorker(server Server, certificate string, port int, target [2]netip.Addr) ([]byte, error) {
	out, ok := checkOutbound(server)
	if !ok || server.Protocol != "hysteria2" || server.Options["sni"] != "proxy.lab.test" || server.Credential == "" || certificate == "" {
		return nil, ErrInvalidProfile
	}
	out["server"] = server.Host
	out["tls"].(map[string]any)["certificate"] = []string{certificate}
	var inputs []map[string]any
	for service, dest := range []int{9201, 9204} {
		for family, addr := range target {
			inputs = append(inputs, map[string]any{"type": "direct", "listen": "127.0.0.1", "listen_port": port + service*2 + family, "override_address": addr.String(), "override_port": dest})
		}
	}
	return json.Marshal(map[string]any{"log": map[string]bool{"disabled": true}, "outbounds": []any{out}, "inbounds": inputs, "route": map[string]string{"final": "selected"}})
}

// ResolveNumeric implements the ordered CIDR subset of a validated profile.
// An unsupported condition fails closed, including on an earlier rule.
func (p Profile) ResolveNumeric(source, target netip.Addr, protocol string) string {
	for _, r := range p.Rules {
		if r.Match != "cidr" {
			return "block"
		}
		if r.Network != "" && r.Network != protocol {
			continue
		}
		if r.Source != "" {
			raw, err := policyPrefix(r.Source, true)
			if err != nil {
				return "block"
			}
			prefix, _ := netip.ParsePrefix(raw)
			if !prefix.Contains(source) {
				continue
			}
		}
		prefix, err := netip.ParsePrefix(r.Domain)
		if err != nil {
			return "block"
		}
		if prefix.Contains(target) {
			return r.Target
		}
	}
	return p.Default
}
