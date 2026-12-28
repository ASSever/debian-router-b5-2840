package privilegedagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

type ServiceChange struct {
	ID       string `json:"id"`
	Action   string `json:"action"`
	Revision string `json:"revision"`
}

type RegistryEntry struct {
	ID           string   `json:"id"`
	Dependencies []string `json:"dependencies"`
	Installed    bool     `json:"installed"`
	Enabled      string   `json:"enabled"`
	Active       bool     `json:"active"`
	Failed       bool     `json:"failed"`
	State        string   `json:"state"`
	Revision     string   `json:"revision"`
	Actions      []string `json:"actions"`
	invocation   string
}

type serviceSpec struct {
	id, unit     string
	dependencies []string
}

func serviceSpecs() []serviceSpec {
	specs := []serviceSpec{
		{"api", "debian-router-api.service", []string{"agent"}},
		{"agent", "debian-router-agent.service", nil},
		{"network", "systemd-networkd.service", nil},
		{"lan-dns", "debian-router-lan-dnsmasq.service", []string{"network"}},
		{"proxy", "debian-router-sing-box.service", []string{"network"}},
		{"zapret", "debian-router-zapret.service", []string{"network"}},
		{"monitor", "debian-router-monitor.service", nil},
		{"failover", "debian-router-failover.service", []string{"proxy", "zapret"}},
		{"recovery", "debian-router-recovery.service", []string{"proxy"}},
		{"mqtt", "debian-router-mqtt.service", []string{"network"}},
		{"ddns", "debian-router-ddns.service", []string{"network"}},
		{"metrics", "debian-router-metrics.service", []string{"agent"}},
		{"pppoe", "debian-router-pppoe.service", []string{"network"}},
		{"ssh", "ssh.service", nil},
	}
	if r, err := roles.Runtime(); err == nil && roles.ValidInterfaceName(r.Management) {
		specs = append(specs, serviceSpec{"management", "ifup@" + r.Management + ".service", nil})
	}
	return specs
}

func serviceUnits() []string {
	var units []string
	for _, spec := range serviceSpecs() {
		units = append(units, spec.unit)
	}
	return units
}

func (c ServiceChange) Validate() string {
	known := false
	for _, s := range serviceSpecs() {
		if c.ID == s.id {
			known = true
			break
		}
	}
	if !known {
		return "unknown_service"
	}
	if c.ID != "monitor" {
		return "service_protected"
	}
	if len(c.Revision) != 64 || strings.Trim(c.Revision, "0123456789abcdef") != "" {
		return "invalid_service_request"
	}
	switch c.Action {
	case "start", "stop", "restart", "enable", "disable":
		return ""
	default:
		return "invalid_service_request"
	}
}

func parseRegistry(raw string, managed bool) []RegistryEntry {
	properties := map[string]map[string]string{}
	for _, block := range strings.Split(strings.TrimSpace(raw), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				fields[k] = v
			}
		}
		properties[fields["Id"]] = fields
	}
	entries := []RegistryEntry{}
	for _, s := range serviceSpecs() {
		p := properties[s.unit]
		e := RegistryEntry{ID: s.id, Dependencies: append([]string{}, s.dependencies...), Actions: []string{}, State: "unavailable", Enabled: "unknown"}
		switch p["LoadState"] {
		case "not-found":
			e.State = "missing"
		case "loaded", "masked", "error", "bad-setting":
			e.Installed = true
			switch p["UnitFileState"] {
			case "enabled", "enabled-runtime", "disabled", "static", "masked", "masked-runtime", "indirect", "generated", "transient", "alias", "linked", "linked-runtime":
				e.Enabled = p["UnitFileState"]
			}
			switch p["ActiveState"] {
			case "active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance", "refreshing":
				e.State = p["ActiveState"]
			}
			e.Active = e.State == "active"
			e.Failed = e.State == "failed"
			e.invocation = p["InvocationID"]
			stock := managed && s.id == "monitor" && p["FragmentPath"] == "/etc/systemd/system/"+s.unit &&
				p["LoadState"] == "loaded" && p["DropInPaths"] == "" && p["NeedDaemonReload"] == "no"
			stable := (e.Enabled == "enabled" || e.Enabled == "disabled") && (e.Active || e.State == "inactive" || e.Failed)
			if stock && stable {
				if e.Active {
					e.Actions = append(e.Actions, "stop", "restart")
				} else {
					e.Actions = append(e.Actions, "start")
				}
				if e.Enabled == "enabled" {
					e.Actions = append(e.Actions, "disable")
				} else {
					e.Actions = append(e.Actions, "enable")
				}
			}
		}
		data, _ := json.Marshal(e)
		e.Revision = fmt.Sprintf("%x", sha256.Sum256(append(data, []byte(e.invocation+"/"+p["StateChangeTimestampMonotonic"])...)))
		entries = append(entries, e)
	}
	return entries
}

// Do not dispatch service operations to an override or an unrelated unit.
func stockMonitor() bool { return stockUnit("monitor") }

func stockUnit(name string) bool {
	const prefix = "/opt/debian-router-b5-2840/"
	unit := "debian-router-" + name + ".service"
	release, err := filepath.EvalSymlinks(prefix + "current")
	if err != nil || filepath.Dir(release) != prefix+"releases" {
		return false
	}
	template, err := os.ReadFile(filepath.Join(release, unit))
	if err != nil || !bytes.Contains(bytes.ReplaceAll(template, []byte("\r\n"), []byte("\n")), []byte("ExecStart=@RELEASE@/router-"+name+"\n")) {
		return false
	}
	file := "/etc/systemd/system/" + unit
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return false
	}
	actual, err := os.ReadFile(file)
	return err == nil && bytes.Equal(actual, bytes.ReplaceAll(template, []byte("@RELEASE@"), []byte(release)))
}

func registry(ctx context.Context) []RegistryEntry {
	args := []string{"--system", "--no-pager", "show", "--property=Id,LoadState,UnitFileState,ActiveState,InvocationID,StateChangeTimestampMonotonic,FragmentPath,DropInPaths,NeedDaemonReload", "--"}
	raw, _ := exec.CommandContext(ctx, "/usr/bin/systemctl", append(args, serviceUnits()...)...).Output()
	return parseRegistry(string(raw), stockMonitor())
}

// ConfigurationRegistry is read-only. The caller owns the installer
// lock and keeps boot policy distinct from live process state.
func ConfigurationRegistry(ctx context.Context) []RegistryEntry { return registry(ctx) }

// SetMonitorBoot runs with the installation lock already held. Never pass
// --now, restart a process or dispatch a command with an imported name.
func SetMonitorBoot(ctx context.Context, mode string) error {
	before := monitorEntry(ctx)
	if len(before.Actions) == 0 || (mode != "enabled" && mode != "disabled") {
		return ErrGenerationChanged
	}
	if before.Enabled == mode {
		return nil
	}
	action := strings.TrimSuffix(mode, "d")
	if controlMonitor(ctx, action) != nil || !serviceResult(before, monitorEntry(ctx), action) {
		return ErrGenerationChanged
	}
	return nil
}
func monitorEntry(ctx context.Context) RegistryEntry {
	for _, e := range registry(ctx) {
		if e.ID == "monitor" {
			return e
		}
	}
	return RegistryEntry{}
}

func serviceResult(before, after RegistryEntry, action string) bool {
	if after.ID != "monitor" || !after.Installed || len(after.Actions) == 0 {
		return false
	}
	switch action {
	case "stop":
		return after.State == "inactive" && after.Enabled == before.Enabled
	case "start", "restart":
		return after.Active && !after.Failed && after.Enabled == before.Enabled && after.invocation != "" && after.invocation != before.invocation
	case "enable", "disable":
		return after.State == before.State && after.invocation == before.invocation && after.Enabled == action+"d"
	}
	return false
}

func controlMonitor(ctx context.Context, action string) error {
	return exec.CommandContext(ctx, "/usr/bin/systemctl", "--system", "--no-ask-password", action, "--", "debian-router-monitor.service").Run()
}

func changeService(c ServiceChange) (result Response) {
	if code := c.Validate(); code != "" {
		return Response{Error: code}
	}
	id := time.Now().UnixNano()
	log.Printf("service_operation id=%d service=monitor action=%s phase=requested", id, c.Action)
	defer func() {
		log.Printf("service_operation id=%d service=monitor action=%s success=%t error=%s", id, c.Action, result.Error == "", result.Error)
	}()
	lock, err := os.OpenFile("/run/lock/debian-router-install.lock", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Response{Error: "service_unavailable"}
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return Response{Error: "service_busy"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	before := monitorEntry(ctx)
	if len(before.Actions) == 0 {
		return Response{Error: "service_unavailable"}
	}
	if before.Revision != c.Revision {
		return Response{Error: "service_changed"}
	}
	allowed := false
	for _, action := range before.Actions {
		if c.Action == action {
			allowed = true
		}
	}
	if !allowed {
		return Response{Error: "service_changed"}
	}
	err = controlMonitor(ctx, c.Action)
	after := monitorEntry(ctx)
	if err == nil && serviceResult(before, after, c.Action) {
		return Response{ServiceResult: &after}
	}
	if restoreMonitor(before) {
		return Response{Error: "service_rolled_back"}
	}
	return Response{Error: "service_restore_failed"}
}

func restoreMonitor(before RegistryEntry) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	current := monitorEntry(ctx)
	if current.ID != "monitor" || !stockMonitor() {
		return false
	}
	if current.Enabled != before.Enabled {
		action := "disable"
		if before.Enabled == "enabled" {
			action = "enable"
		}
		if controlMonitor(ctx, action) != nil {
			return false
		}
	}
	if current.Active != before.Active || current.State != before.State {
		action := "stop"
		if before.Active {
			action = "start"
		}
		if controlMonitor(ctx, action) != nil {
			return false
		}
	}
	current = monitorEntry(ctx)
	return current.State == before.State && current.Enabled == before.Enabled
}
