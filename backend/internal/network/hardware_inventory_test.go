package network

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestHardwareInventoryUsesPhysicalPathAcrossRenameAndMACChanges(t *testing.T) {
	root, udev := t.TempDir(), t.TempDir()
	addPort := func(name, index string) {
		t.Helper()
		writeInterface(t, root, name, map[string]string{
			"ifindex": index, "type": "1", "carrier": "1", "duplex": "full",
			"address": "02:00:00:00:00:42", "addr_assign_type": "3",
		})
		if err := os.Mkdir(filepath.Join(root, name, "device"), 0700); err != nil {
			t.Fatal(err)
		}
		writeInventoryFixture(t, filepath.Join(udev, "n"+index),
			"E:ID_PATH=pci-0000:00:0"+index+".0\nE:ID_NET_DRIVER=igc\n")
	}
	addPort("eth0", "2")
	addPort("eth1", "3")
	writeInterface(t, root, "veth0", map[string]string{"ifindex": "4", "type": "1"})
	writeInterface(t, root, "wifi0", map[string]string{"ifindex": "5", "uevent": "DEVTYPE=wlan"})
	writeInterface(t, root, "unreadable0", nil)
	writeInterface(t, root, "bridge0", map[string]string{"ifindex": "6"})
	writeInterface(t, root, "vlan0", map[string]string{"ifindex": "7"})
	writeInterface(t, root, "tun0", map[string]string{"ifindex": "8"})
	var details []linkDetails
	err := json.Unmarshal([]byte(`[
		{"ifindex":2,"ifname":"eth0","permaddr":"02:00:00:00:00:02"},
		{"ifindex":4,"ifname":"veth0","linkinfo":{"info_kind":"veth"}},
		{"ifindex":6,"ifname":"bridge0","linkinfo":{"info_kind":"bridge"}},
		{"ifindex":7,"ifname":"vlan0","linkinfo":{"info_kind":"vlan"}},
		{"ifindex":8,"ifname":"tun0","linkinfo":{"info_kind":"tun"}}
	]`), &details)
	if err != nil {
		t.Fatal(err)
	}
	read := func() map[string]Interface {
		t.Helper()
		links, err := readHardwareInterfacesFrom(root, udev, details)
		if err != nil {
			t.Fatal(err)
		}
		byName := make(map[string]Interface)
		for _, link := range links {
			byName[link.Name] = link
		}
		return byName
	}
	before := read()
	first, second := before["eth0"].Hardware, before["eth1"].Hardware
	if first.DeviceID == "" || second.DeviceID == "" || first.DeviceID == second.DeviceID ||
		first.Kind != "ethernet" || !first.PhysicalWAN || first.IfIndex != 2 || first.Driver != "igc" ||
		first.Duplex != "full" || first.PermanentMAC != "02:00:00:00:00:02" || second.PermanentMAC != "" {
		t.Fatalf("unexpected physical ports: %+v %+v", first, second)
	}
	if link := before["eth0"]; link.Carrier == nil || !*link.Carrier || link.SpeedMbps != nil {
		t.Fatalf("missing speed changed carrier: %+v", link)
	}
	for name, kind := range map[string]string{
		"veth0": "virtual", "wifi0": "wifi", "bridge0": "bridge", "vlan0": "vlan", "tun0": "tunnel",
		"unreadable0": "unknown",
	} {
		if hardware := before[name].Hardware; hardware.Kind != kind || hardware.PhysicalWAN || hardware.DeviceID != "" {
			t.Errorf("%s: unexpected hardware: %+v", name, hardware)
		}
	}
	if before["unreadable0"].Hardware.Presence != "unknown" {
		t.Fatal("incomplete link must be unknown")
	}
	if err := os.Rename(filepath.Join(root, "eth0"), filepath.Join(root, "renamed")); err != nil {
		t.Fatal(err)
	}
	writeInventoryFixture(t, filepath.Join(root, "renamed", "address"), "02:00:00:00:01:99\n")
	if err := os.RemoveAll(filepath.Join(root, "eth1")); err != nil {
		t.Fatal(err)
	}
	after := read()
	if _, ok := after["eth1"]; ok {
		t.Fatal("removed device is still in the live snapshot")
	}
	if hardware := after["renamed"].Hardware; hardware.DeviceID != first.DeviceID || hardware.PermanentMAC != "" {
		t.Fatalf("rename or changed MAC affected identity or reused stale link details: %+v", hardware)
	}
	if hardware := readHardware(filepath.Join(root, "eth1"), udev, linkDetails{}); hardware.Presence != "missing" {
		t.Fatalf("vanished device must be missing: %+v", hardware)
	}
}

func writeInventoryFixture(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}
