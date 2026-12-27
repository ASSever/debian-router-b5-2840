package privilegedagent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func TestProjectionRejectsRoleChangeBetweenReads(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "roles")
	if err := os.WriteFile(name, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	scan := func() (networkScan, error) {
		info, err := os.Stat(name)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(name)
		return networkScan{"etc/debian-router-roles.json": {info, data}}, err
	}
	got, err := stableProjection(scan, func(files map[string][]byte) (network.ConfirmedNetwork, error) {
		if string(files["reference/roles.json"]) != "original" {
			t.Fatal("missing source")
		}
		return network.ConfirmedNetwork{Mode: "dhcp"}, os.WriteFile(name, []byte("switched"), 0600)
	})
	if !errors.Is(err, errNetworkChanged) || got != nil {
		t.Fatal("mixed owners")
	}
}

// Run explicitly as root inside a disposable, provisioned test guest only.
func TestNetworkProjectionGuest(t *testing.T) {
	mode := os.Getenv("B5_PROJECTION_GUEST")
	if mode == "" {
		t.Skip("requires isolated fixture")
	}
	m, err := network.NewStaticWANManager()
	if err != nil {
		t.Fatal(err)
	}
	result := projectOwners(m, false)
	if mode == "pending" || mode == "hidden" {
		code := "network_pending"
		if mode == "hidden" {
			code = "network_source_unavailable"
		}
		if result.Error != code || result.ConfirmedNetwork != nil {
			t.Fatal("unexpected refusal", result.Error)
		}
		return
	}
	if result.ConfirmedNetwork == nil {
		root, err := os.OpenRoot("/")
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		if _, err := projectionScan(root); err != nil {
			t.Fatal("scan", err)
		}
		t.Fatal("no confirmed network", result.Error)
	}
	c := result.ConfirmedNetwork
	if c.Mode != "dhcp" || c.Static != nil || !c.Observed.LANAddress || !c.Observed.DHCPDNS || !c.Enabled || !c.Observed.Forwarding || c.Routing.IPv6 == nil || !c.Observed.Routing {
		t.Fatalf("guest observations %+v", c.Observed)
	}
}
