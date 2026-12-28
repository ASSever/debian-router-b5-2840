package configplan

import "strings"

// Classifications are server constants, independent of user-supplied values.
// Restart names are groups of potentially affected services, never unit names
// to run. Check names identify which evidence to obtain after a future change.
type Impact struct {
	Owner    string   `json:"owner"`
	Risk     []string `json:"risk"`
	Restart  []string `json:"restart"`
	Requires []string `json:"requires"`
	Check    string   `json:"check"`
}

func impact(path string) Impact {
	key := strings.TrimPrefix(path, "sections.")
	owner, _, _ := strings.Cut(key, ".")
	if owner == "services" || owner == "network" {
		owner = strings.FieldsFunc(key, func(r rune) bool { return r == '.' || r == '[' })[1]
	}
	v := Impact{owner, []string{}, []string{}, []string{}, "export"}
	switch owner {
	case "wan", "line", "dhcp_provider", "pppoe":
		v.Owner = "wan"
		v.Restart = []string{"uplink"}
		v.Requires = []string{"ports", "provider"}
		v.Risk = []string{"connectivity", "access"}
		v.Check = "wan_route"
	case "lan", "bridge":
		v.Owner = "lan"
		v.Restart = []string{"lan", "dnsmasq"}
		v.Requires = []string{"ports", "wan"}
		v.Risk = []string{"connectivity", "access"}
		v.Check = "lan_login"
	case "reservations", "dns":
		v.Restart = []string{"dnsmasq"}
		v.Requires = []string{"lan"}
		v.Check = "lease_dns"
		v.Risk = []string{"connectivity"}
	case "edge", "rules", "routing":
		if owner != "routing" {
			v.Owner = "firewall"
		}
		v.Requires = []string{"wan", "lan"}
		v.Risk = []string{"access", "connectivity"}
		v.Check = "traffic"
	case "transport", "proxy", "vpn", "wifi", "recovery", "failover":
		if owner == "transport" {
			v.Owner = "proxy"
		}
		v.Restart = []string{v.Owner}
		v.Requires = []string{"ports", "credentials"}
		v.Risk = []string{"access", "connectivity"}
		v.Check = "traffic"
	case "panel":
		v.Risk = []string{"access"}
		v.Check = "login"
		if strings.HasPrefix(key, "services.panel.tls") {
			v.Restart = []string{"panel"}
			v.Requires = []string{"certificate"}
		}
	case "sqm_preset":
		v.Owner = "sqm"
		v.Requires = []string{"ports"}
		v.Check = "service"
	case "ddns", "mqtt", "monitoring", "sqm", "zapret":
		v.Restart = []string{owner}
		v.Requires = []string{"wan"}
		if owner == "ddns" || owner == "mqtt" {
			v.Requires = append(v.Requires, "credentials")
		}
		v.Check = "service"
	case "schedule":
		v.Requires = []string{"recipient"}
		v.Check = "archive"
	case "units":
		v.Check = "service"
		v.Risk = []string{"startup", "access"}
	case "dependencies":
		v.Requires = []string{"credentials"}
		v.Check = "policy"
	case "system":
		v.Check = "system"
		if key == "services.system.ntp" {
			v.Restart = []string{"clock"}
		}
	case "devices":
		v.Check = "profiles"
	}
	return v
}
