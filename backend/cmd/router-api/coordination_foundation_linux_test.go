package main

import (
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestCoordinatorFoundationEnvelope(t *testing.T) {
	valid := `{"gateway":"192.0.2.1","trusted_https":true}`
	var proof foundationProof
	if foundationRead(strings.NewReader(valid), 512, &proof) != nil || !proof.TrustedHTTPS {
		t.Fatal("valid proof")
	}
	for _, bad := range []string{valid + valid, strings.ToUpper(valid), strings.Replace(valid, "gateway", "Gateway", 1), valid[:len(valid)-1] + `,"gateway":"x"}`, valid[:len(valid)-1] + `,"extra":false}`, `null`} {
		if foundationRead(strings.NewReader(bad), 512, &proof) == nil {
			t.Fatal("bad proof")
		}
	}
	if foundationRead(strings.NewReader(valid), 10, &proof) == nil {
		t.Fatal("proof too large")
	}
}

func TestCoordinatorFoundationProjection(t *testing.T) {
	c := network.ConfirmedNetwork{Mode: "dhcp", Roles: roles.Active(), LAN: network.LANConfig{Address: "192.0.2.1/24", PoolStart: "192.0.2.100", PoolEnd: "192.0.2.102"},
		Reservations: []network.DHCPReservation{}, DNS: network.LANDNSConfig{Records: []network.DNSRecord{}}, Routing: network.RoutingConfig{Routes: []network.StaticRoute{}}}
	before, refs, err := portable.Applied(c)
	if err != nil {
		t.Fatal(err)
	}
	before.Sections.Network.Bridge = &network.LANBridge{Members: []string{"lan"}}
	target, err := foundationTarget(c, before, refs, false)
	if err != nil || target.LAN.Bridge.Members[0] != c.Roles.LAN || c.LAN.Bridge != nil {
		t.Fatal("logical member", err)
	}
	before.Sections.Network.Bridge.Members[0] = "lan-2"
	if _, err = foundationTarget(c, before, refs, false); err == nil {
		t.Fatal("missing member")
	}
	before.Sections.Network.Bridge = nil
	if _, err = foundationTarget(target, before, refs, false); err == nil {
		t.Fatal("implicit removal")
	}
	if _, err = foundationTarget(target, before, refs, true); err != nil {
		t.Fatal(err)
	}
	before.Sections.Network.Edge.Enabled = true
	if _, err = foundationTarget(c, before, refs, false); err == nil {
		t.Fatal("foreign owner accepted")
	}
}

func TestCoordinatorFoundationWindow(t *testing.T) {
	c := foundationCoordinator()
	j := coordJournal{ID: c.prefix(1) + strings.Repeat("1", 16), Foundation: true, OriginBoot: initialBoot, Stage: "waiting", Window: &trialWindow{initialBoot, 10, 10 + foundationDurationUS}}
	if !c.validMode(j) || trialTest(t.TempDir()).validMode(j) {
		t.Fatal("cross-mode read")
	}
	service, _ := trialUnitText(j)
	for _, part := range []string{"config-rehearsal foundation recover " + j.ID, "systemd-tmpfiles", "SupplementaryGroups=debian-router-agent", "AF_UNIX AF_NETLINK", "Before=debian-router-agent.service debian-router-api.service"} {
		if !strings.Contains(service, part) {
			t.Fatal(part)
		}
	}
	j.Window.DeadlineUS++
	if c.validMode(j) {
		t.Fatal("changed deadline")
	}
}
