package ddns

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleProfile() Profile {
	return Profile{ID: "first", Provider: "dual", Device: "enp1s0", Type: "AAAA", Enabled: true,
		Config: Config{Endpoint: "https://dns.example.test/nic/update", Interface: "enp1s0", IntervalSeconds: 60, Record: "router.example.test"}}
}

func TestProfileGuards(t *testing.T) {
	p := sampleProfile()
	if !p.valid() {
		t.Fatal("valid profile rejected")
	}
	for _, s := range []string{"http://public.example.test/nic/update", "https://127.0.0.1/nic/update", "https://user@provider.example.test/nic/update", "https://provider.example.test/nic/update?token", "https://provider.example.test:8443/nic/update", "https://provider.example.test/path"} {
		if endpoint(s, true) {
			t.Errorf("accepted %q", s)
		}
	}
	p.Provider = "dyndns2"
	p.IntervalSeconds = 300
	if p.valid() {
		t.Fatal("AAAA must be opt-in")
	}
	u := updater{profile: &p}
	for _, s := range []string{"fd00::1", "fe80::1", "::1", "::ffff:192.0.2.1", "192.0.2.1"} {
		if u.usable(netip.MustParseAddr(s)) {
			t.Errorf("accepted %q", s)
		}
	}
	p.AllowPrivate = true
	if !u.usable(netip.MustParseAddr("fd00::1")) {
		t.Fatal("ULA opt-in ignored")
	}
	p.Type = "A"
	p.AllowPrivate = false
	for _, s := range []string{"172.21.8.4", "100.64.0.2", "169.254.1.1", "127.1.1.1"} {
		if u.usable(netip.MustParseAddr(s)) {
			t.Errorf("accepted %q", s)
		}
	}
	now := time.Now()
	if retryAfter("3600", now) != now.Add(time.Hour) {
		t.Fatal("provider cooldown ignored")
	}
}

func TestPrivateStoreAndRevision(t *testing.T) {
	m := manager{dir: t.TempDir(), cfg: settings{Revision: Initial}}
	s := Secret{Username: "synthetic-user", Password: "synthetic-password"}
	c := Change{Revision: Initial, Profile: sampleProfile(), Credentials: &s}
	if code := m.apply(c); code != "" {
		t.Fatal(code)
	}
	if m.apply(c) != "settings_changed" {
		t.Fatal("accepted old revision")
	}
	b, _ := json.Marshal(m.panel())
	config, _ := os.ReadFile(filepath.Join(m.dir, "profiles.json"))
	for _, v := range []string{s.Username, s.Password} {
		if strings.Contains(string(b), v) || strings.Contains(string(config), v) {
			t.Fatal("exposed credential")
		}
	}
	c.Revision = m.cfg.Revision
	c.Credentials = nil
	c.Profile.Endpoint = "https://other.example.test/nic/update"
	if m.apply(c) != "credentials_required" {
		t.Fatal("credential transferred")
	}
	c.Profile = Profile{ID: "first"}
	c.Delete = true
	if m.apply(c) != "" {
		t.Fatal("delete")
	}
	if files, _ := filepath.Glob(filepath.Join(m.dir, "secret-*")); len(files) != 0 {
		t.Fatal("orphaned secret")
	}
}
