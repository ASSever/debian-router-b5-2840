package network

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFoundationRefusesUnsafeProjectionFiles(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "20-lan.network")
	if err := os.WriteFile(file, []byte("profile"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "link")
	if err := os.Symlink(file, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := profileFile(alias, 0, nil, false); err == nil {
		t.Fatal("followed symlink")
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := profileFile(file, 0, nil, false); err == nil {
		t.Fatal("accepted hard link")
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := profileFile(file, 0, nil, false); err == nil {
		t.Fatal("writable by others")
	}
}

func TestFoundationGeneratedModes(t *testing.T) {
	for _, c := range []struct {
		name string
		mode os.FileMode
		ok   bool
	}{
		{"lan", 0640, true}, {"wan", 0400, false}, {"bridge/member", 0644, true}, {"bridge/member", 0600, false},
		{"lan-dnsmasq.conf", 0600, true}, {"lan-nftables.conf", 0640, false},
	} {
		if generatedMode(c.name, c.mode) != c.ok {
			t.Fatal(c)
		}
	}
}

func TestFoundationProfilePathSelection(t *testing.T) {
	dir := t.TempDir()
	m := &StaticWANManager{configPath: filepath.Join(dir, "10-wan.network"), statePath: filepath.Join(dir, "wan-static")}
	direct := m.profilePaths(nil, false)
	if len(direct) != 4 || direct["lan"] != m.lanPath() || direct["wan"] != m.configPath || direct["lan-nftables.conf"] == "" || direct["lan-dnsmasq.conf"] == "" {
		t.Fatal(direct)
	}
	bridged := m.profilePaths(&LANBridge{Members: []string{"test"}}, true)
	if bridged["bridge/19-router-lan-member-test.network"] == "" || bridged["firewall.nft"] == "" || bridged["installed-routes-4.json"] == "" {
		t.Fatal(bridged)
	}
}
