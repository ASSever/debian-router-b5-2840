package vpn

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// The original config, including any PSK, stays in the protected generation.
// Public, comparable metadata contains neither raw directives nor key material.
type credentials struct{ local, remote, psk wgtypes.Key }

func (k credentials) hasPSK() bool { return k.psk != (wgtypes.Key{}) }

type directive struct {
	value string
	line  int
}

func profileError(field string, line int, reason string) error {
	return fmt.Errorf("%w: line %d %s %s", invalid, line, field, reason)
}

// Only names from a fixed vocabulary are safe to echo. A malformed line
// (including a misplaced key) must never be copied into an error.
func profileFields(body string) (map[string]directive, error) {
	if len(body) > 4096 || !utf8.ValidString(body) || strings.ContainsRune(body, 0) {
		return nil, profileError("config", 1, "invalid")
	}
	fields := make(map[string]directive)
	section := ""
	lines := strings.Split(body, "\n")
	for index, raw := range lines {
		n := index + 1
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "[Interface]" || line == "[Peer]" {
			if (line == "[Interface]" && section != "") || (line == "[Peer]" && section != "[Interface]") {
				return nil, profileError(line, n, "unexpected_section")
			}
			section = line
			continue
		}
		if strings.HasPrefix(line, "[") {
			return nil, profileError("section", n, "unsupported")
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		var want string
		switch k {
		case "Address", "PrivateKey", "DNS":
			want = "[Interface]"
		case "PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive":
			want = "[Peer]"
		case "ListenPort", "FwMark", "MTU", "Table", "PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig":
			return nil, profileError(k, n, "unsupported")
		default:
			return nil, profileError("directive", n, "unsupported")
		}
		if section != want {
			return nil, profileError(k, n, "wrong_section")
		}
		if !ok || v == "" {
			return nil, profileError(k, n, "missing_value")
		}
		if _, exists := fields[k]; exists {
			return nil, profileError(k, n, "duplicate")
		}
		fields[k] = directive{v, n}
	}
	for _, k := range []string{"PrivateKey", "Address", "PublicKey", "AllowedIPs", "Endpoint"} {
		if fields[k].line == 0 {
			return nil, profileError(k, len(lines), "missing")
		}
	}
	return fields, nil
}

func prefixes(d directive, name string) (v4, v6 netip.Prefix, err error) {
	for _, value := range strings.Split(d.value, ",") {
		p, e := netip.ParsePrefix(strings.TrimSpace(value))
		switch {
		case e == nil && p.Addr().Is4() && !v4.IsValid():
			v4 = p
		case e == nil && p.Addr().Is6() && !p.Addr().Is4In6() && !v6.IsValid():
			v6 = p
		default:
			return netip.Prefix{}, netip.Prefix{}, profileError(name, d.line, "invalid_prefix")
		}
	}
	return v4, v6, nil
}

const (
	default4    = "0.0.0.0/0"
	defaultDual = default4 + ", ::/0"
)

func (p ClientProfile) invalidField() string {
	if !ipv4(p.Endpoint.Addr()) || p.Endpoint.Port() == 0 {
		return "Endpoint"
	}
	if !ipv4(p.Tunnel4) || p.Tunnel4 == p.Endpoint.Addr() || (p.Tunnel6.IsValid() && !global6(p.Tunnel6)) {
		return "Address"
	}
	if p.DNS.IsValid() && (!ipv4(p.DNS) || p.DNS == p.Endpoint.Addr() || p.DNS == p.Tunnel4) {
		return "DNS"
	}
	if p.Keepalive != 0 && (p.Keepalive < 10 || p.Keepalive > 120) {
		return "PersistentKeepalive"
	}
	expected := default4
	if p.Tunnel6.IsValid() {
		expected = defaultDual
	}
	if p.Allowed != expected {
		return "AllowedIPs"
	}
	return ""
}

func (p ClientProfile) validSelection() bool {
	s := p.Selected
	mac, err := net.ParseMAC(s.MAC)
	if err != nil || len(mac) != 6 || mac.String() != s.MAC || mac[0]&1 != 0 || s.MAC == "00:00:00:00:00:00" || (s.Mode != "kill" && s.Mode != "fallback") {
		return false
	}
	if !ipv4(s.IPv4) || s.IPv4 == p.Tunnel4 || s.IPv4 == p.DNS {
		return false
	}
	if !s.IPv6.IsValid() {
		return !p.Tunnel6.IsValid()
	}
	return global6(s.IPv6) && s.IPv6 != p.Tunnel6
}

// Valid checks the same public constraints for imports and portable files.
func (p ClientProfile) Valid() bool {
	return p.invalidField() == "" && p.validSelection()
}

// The current runtime always installs both defaults and a DNS probe rule.
// Never run a parsed profile with incomplete coverage or silently omit a PSK.
func (p ClientProfile) runnable(k credentials) bool {
	return p.Valid() && p.Tunnel6.IsValid() && p.DNS.IsValid() && p.Keepalive != 0 && !k.hasPSK()
}

func parseProfile(body string) (ClientProfile, credentials, error) {
	f, err := profileFields(body)
	if err != nil {
		return ClientProfile{}, credentials{}, err
	}
	fail := func(k string) (ClientProfile, credentials, error) {
		return ClientProfile{}, credentials{}, profileError(k, f[k].line, "invalid")
	}
	var p ClientProfile
	a, b, err := prefixes(f["Address"], "Address")
	if err != nil {
		return ClientProfile{}, credentials{}, err
	}
	if a.Bits() != 32 || (b.IsValid() && b.Bits() != 128) {
		return fail("Address")
	}
	p.Tunnel4, p.Tunnel6 = a.Addr(), b.Addr()
	a, b, err = prefixes(f["AllowedIPs"], "AllowedIPs")
	if err != nil {
		return ClientProfile{}, credentials{}, err
	}
	if a.String() != default4 || (b.IsValid() && b.String() != "::/0") {
		return fail("AllowedIPs")
	}
	p.Allowed = default4
	if b.IsValid() {
		p.Allowed = defaultDual
	}
	p.Endpoint, err = netip.ParseAddrPort(f["Endpoint"].value)
	if err != nil {
		return fail("Endpoint")
	}
	if dns, ok := f["DNS"]; ok {
		p.DNS, err = netip.ParseAddr(dns.value)
		if err != nil {
			return fail("DNS")
		}
	}
	if keep, ok := f["PersistentKeepalive"]; ok {
		p.Keepalive, err = strconv.Atoi(keep.value)
		if err != nil || p.Keepalive == 0 {
			return fail("PersistentKeepalive")
		}
	}
	if field := p.invalidField(); field != "" {
		return fail(field)
	}
	var k credentials
	k.local, err = privateKey(f["PrivateKey"].value)
	if err != nil {
		return fail("PrivateKey")
	}
	if !validKey(f["PublicKey"].value) {
		return fail("PublicKey")
	}
	k.remote, _ = wgtypes.ParseKey(f["PublicKey"].value)
	if k.local.PublicKey() == k.remote {
		return fail("PublicKey")
	}
	if psk, ok := f["PresharedKey"]; ok {
		if !validKey(psk.value) {
			return fail("PresharedKey")
		}
		k.psk, _ = wgtypes.ParseKey(psk.value)
	}
	return p, k, nil
}

func parseClient(body string, sel Selection) (ClientProfile, credentials, error) {
	p, k, err := parseProfile(body)
	if err != nil {
		return ClientProfile{}, credentials{}, err
	}
	p.Selected = sel
	if !p.validSelection() {
		return ClientProfile{}, credentials{}, fmt.Errorf("%w: selection", invalid)
	}
	return p, k, nil
}

// checkClient is a pure, root-CLI-only preview. No profile, lock, resolver,
// external process or live interface is needed to validate a file.
func checkClient(r Request) ([]byte, error) {
	if r != (Request{Action: "client-check", Config: r.Config, Selection: r.Selection}) {
		return nil, invalid
	}
	p, k, err := parseProfile(r.Config)
	if err != nil {
		return nil, err
	}
	if r.Selection != nil {
		p.Selected = *r.Selection
		if !p.validSelection() {
			return nil, fmt.Errorf("%w: selection", invalid)
		}
	}
	return json.Marshal(struct {
		Profile       ClientProfile `json:"profile"`
		PSK           bool          `json:"preshared_key_set"`
		RuntimeFormat bool          `json:"runtime_format"`
	}{p, k.hasPSK(), p.runnable(k)})
}
