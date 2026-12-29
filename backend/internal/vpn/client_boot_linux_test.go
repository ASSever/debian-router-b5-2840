package vpn

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBootPolicyContainsOnlyTheSelector(t *testing.T) {
	_, sel, _ := clientFixture(t)
	sel.IPv6 = netip.MustParseAddr("2001:db8:64:1::100")
	p := bootPolicy{"lan0", sel}
	data := p.encode()
	if got, err := decodePolicy(data); err != nil || got != p {
		t.Fatal("policy round trip")
	}
	for _, extra := range []string{"endpoint", "private", "psk", "index", "name", "tunnel", "resolver", "config"} {
		if bytes.Contains(bytes.ToLower(data), []byte(extra)) {
			t.Fatal(extra)
		}
	}
	for _, raw := range [][]byte{nil, data[:len(data)-1], append(data, ' '), bytes.Replace(data, []byte("lan0"), []byte("lan1"), 1), bytes.Replace(data, []byte("{"), []byte(`{"permit":true,`), 1)} {
		if _, err := decodePolicy(raw); err == nil {
			t.Fatal("invalid selector accepted")
		}
	}
	for _, bad := range []bootPolicy{{"lo", sel}, {"bad lan", sel}, {"lan0", Selection{}}} {
		if _, err := decodePolicy(bad.encode()); err == nil {
			t.Fatal("invalid field")
		}
	}
	sel.Mode = "fallback"
	if (bootPolicy{"lan0", sel}).valid() {
		t.Fatal("fallback must never arm a guard")
	}
	hold := holdRules("lan0")
	if !strings.Contains(hold, `iifname "lan0" counter drop`) || strings.Contains(hold, "output") || !strings.Contains(hold, "hook forward priority -21; policy drop;") {
		t.Fatal("unsafe quarantine hooks")
	}
}

func TestBootPolicyFileLifecycle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "selector")
	_, sel, _ := clientFixture(t)
	p := bootPolicy{"lan0", sel}
	for range 2 {
		if err := p.commit(name); err != nil {
			t.Fatal(err)
		}
		if got, err := readPolicy(name); err != nil || got != p {
			t.Fatal("durable selector lost")
		}
	}
	other := bootPolicy{"lan1", sel}
	if other.commit(name) == nil {
		t.Fatal("overwritten without release")
	}
	link := name + "-link"
	if err := os.Symlink(name, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPolicy(link); err == nil {
		t.Fatal("followed symlink")
	}
	if err := os.Chmod(name, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPolicy(name); err == nil {
		t.Fatal("unsafe permissions")
	}
	if err := os.Chmod(name, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(name, name+"-alias"); err != nil {
		t.Fatal(err)
	}
	if _, err := readPolicy(name); err == nil {
		t.Fatal("hard link")
	}
}
