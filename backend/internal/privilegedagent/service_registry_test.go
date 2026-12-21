package privilegedagent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRegistryAllowedIDsAndActions(t *testing.T) {
	revision := strings.Repeat("a", 64)
	for _, s := range serviceSpecs() {
		for _, action := range []string{"stop", "restart", "start", "enable", "disable"} {
			c := ServiceChange{ID: s.id, Revision: revision, Action: action}
			if (c.Validate() == "") != (s.id == "monitor") {
				t.Error(c)
			}
		}
	}
	for _, c := range []ServiceChange{
		{"monitor", "stop", ""}, {"monitor", "restart; true", revision}, {"ssh.service", "stop", revision}, {"--root", "stop", revision}, {"monitor.service", "enable", revision}, {"monitor", "mask", revision},
	} {
		if c.Validate() == "" {
			t.Error(c)
		}
	}
}

func TestRegistrySeparatesFailureAndBootState(t *testing.T) {
	raw := `Id=debian-router-monitor.service
LoadState=loaded
FragmentPath=/etc/systemd/system/debian-router-monitor.service
NeedDaemonReload=no
UnitFileState=disabled
ActiveState=failed
Environment=SECRET_FIXTURE

Id=unlisted.service
ActiveState=active

Id=debian-router-api.service
LoadState=loaded
ActiveState=active
UnitFileState=enabled`
	entries := parseRegistry(raw, true)
	data, _ := json.Marshal(entries)
	if strings.Contains(string(data), "SECRET_FIXTURE") || strings.Contains(string(data), "unlisted") {
		t.Fatal("unexpected fields")
	}
	found := false
	for _, e := range entries {
		if e.ID == "monitor" {
			found = true
			if e.Enabled != "disabled" || !e.Installed || e.Active || !e.Failed || len(e.Actions) != 2 {
				t.Fatal(e)
			}
		} else if len(e.Actions) != 0 {
			t.Fatal(e)
		}
	}
	if !found {
		t.Fatal("monitor absent")
	}
	for _, e := range parseRegistry(strings.Replace(raw, "NeedDaemonReload=no", "NeedDaemonReload=yes", 1), true) {
		if len(e.Actions) != 0 {
			t.Fatal("reload pending")
		}
	}
}

func TestServiceReadbackRequiresNewInvocation(t *testing.T) {
	before := RegistryEntry{ID: "monitor", Installed: true, Active: true, State: "active", Enabled: "enabled", Actions: []string{"restart"}, invocation: "old"}
	after := before
	if serviceResult(before, after, "restart") {
		t.Fatal("unchanged invocation")
	}
	after.invocation = "new"
	if !serviceResult(before, after, "restart") {
		t.Fatal("restart not recognized")
	}
	after.Failed = true
	if serviceResult(before, after, "restart") {
		t.Fatal("failure ignored")
	}
}
