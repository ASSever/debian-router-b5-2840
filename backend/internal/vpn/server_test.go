package vpn

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVPNServer(t *testing.T) {
	dir := t.TempDir()
	s, _ := current(dir)
	cfg := Server{netip.MustParsePrefix("10.55.0.1/24"), netip.MustParseAddrPort("198.51.100.1:51820")}
	if s.edit(Request{Action: "configure", Server: &cfg}) != nil {
		t.Fatal("server")
	}
	first := Peer{Name: "one", Allowed: netip.MustParsePrefix("10.55.0.2/32"), Zone: "wan", Target: netip.MustParseAddr("203.0.113.1")}
	if s.edit(Request{Action: "add", Peer: &first}) != nil {
		t.Fatal("peer")
	}
	if stage(dir, &s) != nil || publish(dir, s.Revision) != nil {
		t.Fatal("stage")
	}
	if fi, err := os.Stat(filepath.Join(dir, s.Revision)); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("permissions")
	}
	config, err := s.export("one", false)
	if err != nil || bytes.Contains(config, []byte(s.Key)) || !bytes.Contains(config, []byte("AllowedIPs = 203.0.113.1/32")) {
		t.Fatal("export")
	}
	for _, bad := range []string{"10.55.0.0/24", "10.55.0.2/32", "10.55.0.1/32", "10.55.0.255/32", "10.6.1.1/32", "::/0"} {
		old, err := current(dir)
		other := first
		other.Name = "two"
		other.Allowed = netip.MustParsePrefix(bad)
		if err != nil || old.edit(Request{Action: "add", Peer: &other}) == nil {
			t.Fatal(bad)
		}
	}
	if s.edit(Request{Action: "revoke", Name: "one"}) != nil {
		t.Fatal("revoke")
	}
	if _, err := s.export("one", true); err == nil {
		t.Fatal("revoked export")
	}
	for _, bad := range []string{`{"action":"enable","shell":"id"}`, `{"action":"status"}{}`, strings.Repeat("X", 8193)} {
		if _, err := Decode(strings.NewReader(bad)); err == nil {
			t.Fatal("decode")
		}
	}
}
