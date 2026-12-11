package network

import (
	"errors"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestPlanRoleChangeKeepsManagementAndRequiresOwnedPhysicalPorts(t *testing.T) {
	active := roles.Resolver{WAN: "uplink0", LAN: "home0", Management: "console0"}
	carrier := true
	links := []Interface{
		{Name: "uplink0", Hardware: &InterfaceHardware{Presence: "present", PhysicalWAN: true, DeviceID: "uplink-id"}},
		{Name: "home0", Hardware: &InterfaceHardware{Presence: "present", PhysicalWAN: true, DeviceID: "home-id"}},
		{Name: "console0", Carrier: &carrier, Hardware: &InterfaceHardware{Presence: "present"}},
		{Name: "external0", Hardware: &InterfaceHardware{Presence: "present", PhysicalWAN: true, DeviceID: "external-id"}},
	}
	swap := RoleBinding{WAN: "home0", LAN: "uplink0", WANDeviceID: "home-id", LANDeviceID: "uplink-id"}
	plan, err := PlanRoleChange(active, links, swap, 8)
	if err != nil || plan.Current != active || plan.Revision != 8 ||
		plan.Candidate != (roles.Resolver{WAN: "home0", LAN: "uplink0", Management: "console0"}) {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	for _, entry := range []struct {
		name string
		edit func(*RoleBinding)
		want error
	}{
		{"duplicate", func(b *RoleBinding) { b.LAN = b.WAN }, ErrRoleSelection},
		{"management", func(b *RoleBinding) { b.LAN = active.Management }, ErrRoleSelection},
		{"external", func(b *RoleBinding) { b.LAN, b.LANDeviceID = "external0", "external-id" }, ErrRoleSelection},
		{"replaced hardware", func(b *RoleBinding) { b.LANDeviceID = "old-id" }, ErrRoleDeviceChanged},
	} {
		t.Run(entry.name, func(t *testing.T) {
			binding := swap
			entry.edit(&binding)
			if _, err := PlanRoleChange(active, links, binding, 8); !errors.Is(err, entry.want) {
				t.Fatalf("got %v, want %v", err, entry.want)
			}
		})
	}
	if _, err := PlanRoleChange(active, links[1:], swap, 8); !errors.Is(err, ErrRoleDeviceChanged) {
		t.Fatalf("missing WAN device: %v", err)
	}
	if present := ObserveRolePresence(active, links[1:]); present != (RolePresence{LAN: true, Management: true}) {
		t.Fatalf("unexpected presence with missing WAN: %+v", present)
	}
	carrier = false
	if _, err := PlanRoleChange(active, links, swap, 8); !errors.Is(err, ErrRoleManagement) {
		t.Fatalf("management without carrier: %v", err)
	}
}

func TestRebindRoleProfileChangesOnlyTheSingleExactMatch(t *testing.T) {
	source := "# keep\r\n[Match]\r\nName=old0\r\n\r\n[Network]\r\nDescription=old0\r\nDHCP=ipv4\r\n"
	want := "# keep\r\n[Match]\r\nName=new0\r\n\r\n[Network]\r\nDescription=old0\r\nDHCP=ipv4\r\n"
	if got, err := rebindRoleProfile([]byte(source), "old0", "new0"); err != nil || string(got) != want {
		t.Fatalf("profile = %q, %v", got, err)
	}
	for _, profile := range []string{
		"[Match]\nName=old0 other0\n",
		"[Match]\nName=old0\nMACAddress=00:00:00:00:00:00\n",
		"[Match]\nName=old0\n[Match]\nName=old0\n",
		"[Network]\nName=old0\n",
	} {
		if _, err := rebindRoleProfile([]byte(profile), "old0", "new0"); !errors.Is(err, ErrRoleExternalProfile) {
			t.Errorf("external profile %q: %v", profile, err)
		}
	}
}
