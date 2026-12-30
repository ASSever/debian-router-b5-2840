package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

type snapshotClass struct {
	ID       string   `json:"id"`
	Adapter  int      `json:"adapter"`
	Use      string   `json:"use"`
	Requires []string `json:"requires,omitempty"`
	Members  []string `json:"members,omitempty"`
	Bytes    int      `json:"bytes"`
	Absent   string   `json:"absent,omitempty"`
}

// These IDs are checked against the settings registry. The restore worker
// still authorizes each individual operation independently.
var snapshotAdapters = []struct{ id, use, requires, absent string }{
	{"roles", "compare", "", ""},
	{"wan.line", "compare", "roles wan.ip", "base-line"},
	{"wan.ip", "compare", "roles", "unconfigured"},
	{"wan.pppoe", "compare", "roles wan.ip", "not-configured"},
	{"wan.backup", "compare", "roles routing", "not-configured"},
	{"lan", "pool-only", "roles", "unconfigured"},
	{"lan.reservations", "compare", "lan", "no-reservations-file"},
	{"lan.dns", "compare", "lan", "default-policy"},
	{"firewall", "compare", "roles lan", "not-configured"},
	{"routing", "compare", "roles lan", "default-routes"},
	{"sqm", "compare", "roles", "no-retained-runtime-profile"},
	{"network.journal", "excluded", "", "unfinished-transaction"},
	{"devices", "merge", "lan", ""},
	{"draft", "compare", "database", "never-saved"},
	{"database", "compare", "", ""},
	{"access", "compare", "database", "default-session-policy"},
	{"backup", "compare", "services", ""},
	{"restore", "excluded", "", "transaction-local"},
	{"subscription", "compare", "", "not-configured"},
	{"proxy", "compare", "subscription", "not-installed"},
	{"vpn", "compare", "roles", ""},
	{"zapret", "compare", "roles", "default-profile"},
	{"monitor", "manual-only", "services", "default-probes"},
	{"failover", "compare", "services proxy zapret", "not-configured"},
	{"recovery", "compare", "services proxy", "not-configured"},
	{"ddns", "compare", "services", "not-configured"},
	{"mqtt", "compare", "services", "not-configured"},
	{"wifi", "compare", "roles", "no-retained-runtime-profile"},
	{"maintenance", "compare", "", ""},
	{"services", "compare", "", ""},
	{"update", "computed", "", ""},
	{"tls", "compare", "services", ""},
	{"containers", "excluded", "", "external-owner"},
	{"history", "excluded", "", "observations"},
	{"diagnostics", "excluded", "", "external-or-transient"},
	{"agent.contract", "excluded", "", "wire-only"},
}

const agentDir = "var/lib/debian-router-agent/"
const managedDir = "etc/debian-router-b5-2840/"

func fileClass(name string) string {
	if base, ok := strings.CutPrefix(name, "etc/systemd/network/"); ok {
		switch {
		case strings.HasSuffix(base, ".conf"):
			return "routing"
		case strings.HasPrefix(base, "09-router-wan"):
			return "wan.line"
		case base == "10-wan.network":
			return "wan.ip"
		case base == "09-router-ppp.network":
			return "wan.pppoe"
		case base == "20-router-dhcp.hosts":
			return "lan.reservations"
		default:
			return "lan"
		}
	}
	switch name {
	case "reference/pppoe.json":
		return "wan.pppoe"
	case "reference/credentials.json":
		return "backup"
	case "reference/sqm-preset.json":
		return "sqm"
	case "reference/roles.json":
		return "roles"
	case "reference/system.json":
		return "maintenance"
	case "reference/wireguard.json":
		return "vpn"
	case "reference/schedule.json":
		return "backup"
	case agent.APIBackupSubscription:
		return "subscription"
	case agentDir + "pppoe-active/options":
		return "wan.pppoe"
	case agentDir + "lan-dns-settings.json":
		return "lan.dns"
	case agentDir + "firewall.json", agentDir + "firewall-rules.json", agentDir + "igd-permissions.json":
		return "firewall"
	case agentDir + "routing.json":
		return "routing"
	case "etc/debian-router-sing-box.json", agentDir + "proxy-routing/active/config.json", agentDir + "proxy-routing/active/profile.json":
		return "proxy"
	case managedDir + "zapret/current/profile", managedDir + "zapret/current/exclude-hosts.txt":
		return "zapret"
	}
	for _, prefix := range []string{"reference/", managedDir} {
		if short, ok := strings.CutPrefix(name, prefix); ok {
			return strings.TrimSuffix(short, ".json")
		}
	}
	return ""
}

func digestSet(v any) string {
	b, _ := json.Marshal(v)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func (f *snapshotFormat) inventory(settings map[string]string, dbSize int, configs []agent.BackupConfig) error {
	groups := map[string]*snapshotClass{}
	f.Coverage = make([]snapshotClass, len(snapshotAdapters))
	for i, a := range snapshotAdapters {
		f.Coverage[i] = snapshotClass{ID: a.id, Adapter: 1, Use: a.use, Requires: strings.Fields(a.requires), Absent: a.absent}
		if a.requires == "" {
			f.Coverage[i].Requires = nil
		}
		groups[a.id] = &f.Coverage[i]
	}
	add := func(id, name string, size int) {
		group := groups[id]
		group.Members = append(group.Members, name)
		group.Bytes += size
		group.Absent = ""
	}
	add("database", "database/router.db", dbSize)
	for key, id := range map[string]string{"snapshot.devices": "devices", "desired.config": "draft", "admin.session_policy": "access"} {
		if raw, ok := settings[key]; ok {
			add(id, "database/router.db#"+key, len(raw))
		}
	}
	if settings["snapshot.devices"] == "" {
		return errInvalidArchive
	}
	files := map[string][]byte{}
	agentHashes, apiHashes := map[string]string{}, map[string]string{}
	for _, cfg := range configs {
		group := fileClass(cfg.Name)
		if strings.HasSuffix(cfg.Name, ".json") {
			var data map[string]json.RawMessage
			if json.Unmarshal(cfg.Data, &data) != nil || len(data) == 0 {
				return errInvalidArchive
			}
		}
		if groups[group] == nil || len(cfg.Data) == 0 && !strings.HasSuffix(cfg.Name, "/exclude-hosts.txt") && !strings.HasSuffix(cfg.Name, "/20-router-dhcp.hosts") {
			return errInvalidArchive
		}
		if _, ok := files[cfg.Name]; ok {
			return errInvalidArchive
		}
		files[cfg.Name] = cfg.Data
		add(group, "configs/"+cfg.Name, len(cfg.Data))
		hashes := agentHashes
		if group == "subscription" || group == "tls" || group == "backup" {
			hashes = apiHashes
		}
		hashes[cfg.Name] = fmt.Sprintf("%x", sha256.Sum256(cfg.Data))
		if cfg.Name == agentDir+"routing.json" {
			var r struct {
				Backup json.RawMessage `json:"backup_wan"`
			}
			if json.Unmarshal(cfg.Data, &r) != nil {
				return errInvalidArchive
			}
			if len(r.Backup) > 0 && string(r.Backup) != "null" {
				add("wan.backup", "configs/"+cfg.Name+"#backup_wan", len(r.Backup))
			}
		}
	}
	if err := validateServiceMembers(files, f.Version); err != nil {
		return err
	}
	var system struct {
		Release string `json:"release"`
	}
	if json.Unmarshal(files["reference/system.json"], &system) != nil || system.Release == "" {
		return errInvalidArchive
	}
	add("update", "configs/reference/system.json#release", len(system.Release))
	for i := range f.Coverage {
		row := &f.Coverage[i]
		slices.Sort(row.Members)
		if row.Absent == "" && len(row.Members) == 0 {
			return errInvalidArchive
		}
	}
	f.AgentGeneration = digestSet(agentHashes)
	f.APIGeneration = digestSet([]map[string]string{settings, apiHashes})
	return nil
}

func validateServiceMembers(files map[string][]byte, version int) error {
	for _, name := range []string{"system", "roles", "wireguard", "services", "schedule", "tls"} {
		var obj map[string]json.RawMessage
		if json.Unmarshal(files["reference/"+name+".json"], &obj) != nil || len(obj) == 0 {
			return errInvalidArchive
		}
	}
	for _, k := range []string{"reference/monitor.json", managedDir + "monitor.json"} {
		if data, ok := files[k]; ok && monitor.ValidateBackup(data) != nil {
			return errInvalidArchive
		}
	}
	var schedule archiveSchedule
	if json.Unmarshal(files["reference/schedule.json"], &schedule) != nil || !schedule.valid() || schedule.Revision == "" {
		return errInvalidArchive
	}
	var state struct {
		Enabled map[string]string
		Links   struct{ Proxy, Zapret string }
	}
	if json.Unmarshal(files["reference/services.json"], &state) != nil || len(state.Enabled) == 0 {
		return errInvalidArchive
	}
	has := func(k string) bool { _, ok := files[k]; return ok }
	const active = agentDir + "proxy-routing/active/"
	const zap = managedDir + "zapret/current/"
	if (state.Links.Zapret != "") != has(zap+"profile") || has(zap+"profile") != has(zap+"exclude-hosts.txt") {
		return errInvalidArchive
	}
	if version == 5 {
		return validatePublicFiles(files, state.Links.Proxy)
	}
	if (state.Links.Proxy != "") != has(active+"config.json") ||
		(state.Links.Proxy != "" && state.Links.Proxy != "initial") != has(active+"profile.json") {
		return errInvalidArchive
	}
	var catalog proxy.Subscription
	if raw, ok := files[agent.APIBackupSubscription]; ok {
		if json.Unmarshal(raw, &catalog) != nil || catalog.Report.ID == "" {
			return errInvalidArchive
		}
	}
	if raw, ok := files[active+"profile.json"]; ok {
		var p proxy.Profile
		if json.Unmarshal(raw, &p) != nil || p.Default == "" {
			return errInvalidArchive
		}
		if err := proxy.CheckSnapshotProfile(catalog, p, files[active+"config.json"]); err != nil {
			return errSnapshotBusy
		}
	}
	return nil
}
