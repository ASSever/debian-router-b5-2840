package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/mqtt"
	p "github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// Aliases are local to an owner list. Never put a private name, a digest
// of a password, or a store locator into an editable reference.
func aliasFor(kind string, index int) string { return fmt.Sprintf("%s-%04d", kind, index+1) }

type configurationFiles map[string][]byte

func (f configurationFiles) reference(key string, out any) bool {
	return json.Unmarshal(f["reference/"+key+".json"], out) == nil
}

func projectServices(f configurationFiles, names roles.Resolver, policy authsession.Policy) (*p.Services, error) {
	var system struct{ Hostname, Clock string }
	var units struct{ Enabled map[string]string }
	var certs map[string]archivedCertificate
	var schedule archiveSchedule
	if !f.reference("system", &system) || !f.reference("services", &units) || !f.reference("schedule", &schedule) || !f.reference("tls", &certs) {
		return nil, errInvalidArchive
	}
	s := &p.Services{
		System:   p.SystemSettings{Hostname: system.Hostname},
		Panel:    p.PanelPolicy{Idle: int(policy.Idle), Absolute: int(policy.Absolute), TLS: certs["tls"].Source, LAN: certs["tls-lan"].Source},
		Schedule: p.BackupPolicy{Enabled: schedule.Enabled, Hours: schedule.Hours, Keep: schedule.Keep, MiB: schedule.MiB},
		Zapret:   p.ZapretPolicy{Profile: "builtin", Exclude: []string{}},
		DDNS:     []p.DDNSProfile{}, MQTT: []p.MQTTProfile{},
	}
	clock := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(system.Clock), "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok || clock[key] != "" {
			return nil, errInvalidArchive
		}
		clock[key] = val
	}
	s.System.Timezone = clock["Timezone"]
	if clock["NTP"] != "yes" && clock["NTP"] != "no" {
		return nil, errInvalidArchive
	}
	s.System.NTP = clock["NTP"] == "yes"
	if schedule.Recipient != "" {
		s.Schedule.Recipient = "backup-recipient"
	}
	for id, mode := range units.Enabled {
		s.Units = append(s.Units, p.UnitPolicy{ID: id, Mode: mode})
	}
	for id, mode := range referencePolicy(f) {
		s.Dependencies = append(s.Dependencies, p.Dependency{ID: id, Policy: mode})
	}
	const zap = managedDir + "zapret/current/"
	if raw := f[zap+"profile"]; raw != nil {
		s.Zapret.Profile = strings.TrimSuffix(string(raw), "\n")
		s.Zapret.Exclude = append([]string{}, strings.Fields(string(f[zap+"exclude-hosts.txt"]))...)
	}
	if f["reference/wifi.json"] != nil {
		var wifi struct {
			Channel  int
			Security string
			Wired    bool
		}
		if !f.reference("wifi", &wifi) {
			return nil, errInvalidArchive
		}
		s.WiFi = &p.AccessPoint{Identity: "wifi", Channel: wifi.Channel, Security: wifi.Security, Wired: wifi.Wired}
	}
	if f["reference/sqm-preset.json"] != nil && !f.reference("sqm-preset", &s.SQMPreset) {
		return nil, errInvalidArchive
	}
	if f["reference/sqm.json"] != nil && !f.reference("sqm", &s.SQM) {
		return nil, errInvalidArchive
	}
	if err := f.projectPublishers(s, names); err != nil {
		return nil, err
	}
	if err := f.projectTunnels(s); err != nil {
		return nil, err
	}
	groups, err := f.projectTransport(s)
	if err != nil {
		return nil, err
	}
	if err := f.projectProbes(s, names, groups); err != nil {
		return nil, err
	}
	return s, nil
}

func roleAlias(r roles.Resolver, device string) string {
	switch device {
	case "":
		return "external"
	case r.WAN:
		return "wan"
	case r.LAN:
		return "lan"
	case r.Management:
		return "management"
	case roles.WANVLAN:
		return "wan-vlan"
	case roles.WANPPP:
		return "pppoe"
	default:
		return "external"
	}
}

func (f configurationFiles) projectPublishers(s *p.Services, names roles.Resolver) error {
	addDNS := func(id string, d ddns.Profile) {
		address := "interface"
		if d.AddressURL != "" {
			address = "url-ref"
		}
		s.DDNS = append(s.DDNS, p.DDNSProfile{ID: id, Enabled: d.Enabled, Provider: d.Provider, Record: d.Record, Type: d.Type, Port: roleAlias(names, d.Device), Account: "ddns-" + id, Address: address, AllowPrivate: d.AllowPrivate, Interval: d.IntervalSeconds})
	}
	if raw := f[managedDir+"ddns.json"]; raw != nil {
		d, err := ddns.ParseConfig(raw)
		if err != nil {
			return errInvalidArchive
		}
		addDNS("manual", ddns.Profile{Config: d, Provider: "manual", Type: "A", Device: d.Interface, Enabled: true})
	}
	if f["reference/ddns.json"] != nil {
		var data struct{ Profiles []ddns.Profile }
		if !f.reference("ddns", &data) {
			return errInvalidArchive
		}
		seen := map[string]bool{}
		for i, d := range data.Profiles {
			if seen[d.ID] || !(ddns.Change{Revision: ddns.Initial, Profile: d}).Valid() {
				return errInvalidArchive
			}
			seen[d.ID] = true
			addDNS(aliasFor("profile", i), d)
		}
	}
	addMQTT := func(id string, m mqtt.Settings) error {
		u, err := url.Parse(m.Broker)
		if err != nil {
			return errInvalidArchive
		}
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil {
			return errInvalidArchive
		}
		s.MQTT = append(s.MQTT, p.MQTTProfile{ID: id, Enabled: m.Enabled, Account: "mqtt-" + id, Protocol: u.Scheme, Port: uint16(port), CA: m.CA != "", Plain: m.PlainLAN, Interval: m.IntervalSeconds, Discovery: m.Discovery})
		return nil
	}
	if raw := f[managedDir+"mqtt.json"]; raw != nil {
		cfg, err := mqtt.ParseConfig(raw)
		if err != nil || addMQTT("manual", mqtt.Settings{Config: cfg, Enabled: true}) != nil {
			return errInvalidArchive
		}
	}
	if f["reference/mqtt.json"] != nil {
		var data struct{ Settings mqtt.Settings }
		if !f.reference("mqtt", &data) || !(mqtt.Change{Revision: mqtt.Empty().Revision, Settings: data.Settings}).Valid() {
			return errInvalidArchive
		}
		return addMQTT("panel", data.Settings)
	}
	return nil
}

func (f configurationFiles) projectProbes(s *p.Services, names roles.Resolver, groups map[string]string) error {
	add := func(id string, data []byte) error {
		cfg, err := monitor.ConfiguredProbes(data)
		if err != nil {
			return errInvalidArchive
		}
		m := p.MonitorProfile{ID: id, Interval: cfg.IntervalSeconds, Timeout: cfg.TimeoutSeconds, DNS: cfg.DNSServer}
		for i, t := range cfg.Targets {
			m.Targets = append(m.Targets, p.MonitorTarget{ID: aliasFor("target", i), Kind: t.Kind, Path: t.Path, Address: t.Address, TLS: t.TLSName, Query: t.Query})
		}
		s.Monitoring = append(s.Monitoring, m)
		return nil
	}
	if raw := f[managedDir+"monitor.json"]; raw != nil && add("manual", raw) != nil {
		return errInvalidArchive
	}
	if raw := f["reference/monitor.json"]; raw != nil && add("panel", raw) != nil {
		return errInvalidArchive
	}
	if len(s.Monitoring) == 0 && add("builtin", nil) != nil {
		return errInvalidArchive
	}
	if raw := f[managedDir+"failover.json"]; raw != nil {
		var v struct {
			LAN      string `json:"lan_interface"`
			WAN      string `json:"wan_interface"`
			Prefix   string `json:"lan_prefix"`
			Address  string `json:"lan_address"`
			Target   string `json:"target_ip"`
			URL      string `json:"probe_url"`
			CA       string `json:"ca_file"`
			Interval int    `json:"interval_seconds"`
		}
		v.Interval = 5
		if json.Unmarshal(raw, &v) != nil || v.URL == "" {
			return errInvalidArchive
		}
		s.Failover = &p.FailoverProbe{Endpoint: "failover", CA: v.CA != "", Interval: v.Interval, LAN: roleAlias(names, v.LAN), WAN: roleAlias(names, v.WAN), Prefix: v.Prefix, Address: v.Address, Target: v.Target}
	}
	if raw := f[managedDir+"recovery.json"]; raw != nil {
		var v struct {
			Group    string `json:"group"`
			Status   int    `json:"expected_status"`
			CA       string `json:"ca_file"`
			Interval int    `json:"interval_seconds"`
		}
		v.Interval, v.Status = 15, 204
		if json.Unmarshal(raw, &v) != nil || v.Group == "" {
			return errInvalidArchive
		}
		group := groups["group:"+v.Group]
		if group == "" {
			group = "external"
		}
		s.Recovery = &p.RecoveryProbe{Group: group, Status: v.Status, Endpoint: "recovery", CA: v.CA != "", Interval: v.Interval}
	}
	return nil
}
