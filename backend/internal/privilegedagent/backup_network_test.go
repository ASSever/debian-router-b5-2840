package privilegedagent

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestNetworkBackupBounds(t *testing.T) {
	for _, name := range []string{"09-router-wan.network", "19-router-lan.10.netdev", "19-router-lan-bridge.netdev", "19-router-lan-member-port0.network", "19-router-lan.10.network.d/50-router-ipv6.conf"} {
		path := "etc/systemd/network/" + name
		if !IsNetworkBackup(path) || IsBackupConfig(path) {
			t.Fatal("read versus restore permissions", name)
		}
	}
	for _, name := range []string{"../10-wan.network", "19-router-lan.0001.network", "19-router-lan-member-../port.network", "20-lan.network.d/foreign.conf", "09-router-wan.netdev"} {
		if IsNetworkBackup("etc/systemd/network/" + name) {
			t.Fatal(name)
		}
	}
	data, err := roleReference([]byte(`{"wan":"private-marker","wan":"left0","lan":"right0","management":"console0"}`))
	if err != nil || bytes.Contains(data, []byte("private-marker")) {
		t.Fatal("unexpected role fields")
	}
}

// Run as root only in a disposable Linux VM. No host configuration is used.
func TestNetworkBackupSubstitution(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires VM root")
	}
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	create := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	file := create("etc/systemd/network/20-lan.network")
	first, err := scanNetwork(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(create("replace"), file); err != nil {
		t.Fatal(err)
	}
	second, err := scanNetwork(root)
	if err != nil || first.same(second) {
		t.Fatal("same bytes, different inode")
	}
	if err := os.WriteFile(file, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	third, err := scanNetwork(root)
	if err != nil || second.same(third) {
		t.Fatal("same inode, changed contents")
	}
	check := func() {
		t.Helper()
		if _, err := readBackupConfigs(dir); err == nil {
			t.Fatal("unsafe profile accepted")
		}
	}
	extra := create("run/systemd/network/20-lan.network.d/override.conf")
	check()
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0666); err != nil {
		t.Fatal(err)
	}
	check()
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(file, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	check()
	if err := os.Chown(file, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(file, (64<<10)+1); err != nil {
		t.Fatal(err)
	}
	check()
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(create("other"), file); err != nil {
		t.Fatal(err)
	}
	check()
}
