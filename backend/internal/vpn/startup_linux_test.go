package vpn

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func testGrant() startupPolicy {
	return startupPolicy{
		Role: "client", Generation: strings.Repeat("a", 32), Digest: strings.Repeat("b", 64),
		Token: strings.Repeat("d", 32), Ports: roles.LegacyB5(), Strict: true, Resolver: "192.0.2.9",
	}
}

func TestStartupPolicyConstraints(t *testing.T) {
	p := testGrant()
	if !p.valid() || p.revision() != p.Token || bytes.Contains(p.encode(), []byte("key")) {
		t.Fatal("valid intent")
	}
	for _, edit := range []func(*startupPolicy){
		func(p *startupPolicy) { p.Role = "once" },
		func(p *startupPolicy) { p.Role = "server" },
		func(p *startupPolicy) { p.Role = "" },
		func(p *startupPolicy) { p.Ports.WAN = p.Ports.LAN },
		func(p *startupPolicy) { p.Digest = "../outside" },
		func(p *startupPolicy) { p.Generation = "initial" },
		func(p *startupPolicy) { p.Resolver = "127.0.0.1" },
		func(p *startupPolicy) { p.Token = "bad" },
	} {
		candidate := p
		edit(&candidate)
		if candidate.valid() {
			t.Fatal("accepted invalid intent")
		}
	}
	if matchEdgeCount(1, 2, true) || matchEdgeCount(1, 2, false) || !matchEdgeCount(0, 2, true) || !matchEdgeCount(2, 2, false) {
		t.Fatal("edge ownership")
	}
}

func TestStartupRetryBound(t *testing.T) {
	var delays []time.Duration
	r := restoreStartup(roles.LegacyB5(), func(func() error) error { return errors.New("busy") }, func(d time.Duration) { delays = append(delays, d) })
	if r.Attempts != 5 || r.Reason != "network_or_policy_unavailable" || len(delays) != 4 {
		t.Fatal("retry budget")
	}
	for i, d := range delays {
		if d <= 0 || i > 0 && d <= delays[i-1] {
			t.Fatal("invalid backoff")
		}
	}
}

func TestStartupPolicyCrashBoundaries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned policy directory")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, filepath.Base(StartupPath))
	empty := startupPolicy{}
	if p, e := readStartup(path); e != nil || p != empty || p.revision() != "initial" {
		t.Fatal("missing record promoted")
	}
	if e := os.WriteFile(path+".aborted", []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if p, e := readStartup(path); e != nil || p != empty {
		t.Fatal("partial intent applied")
	}
	saved, e := testGrant().save(path, empty)
	if e != nil {
		t.Fatal(e)
	}
	if !StartupGuardRequired(dir) || !StartupPendingAt(dir) {
		t.Fatal("strict grant not detected")
	}
	if p, e := readStartup(path); e != nil || p != saved {
		t.Fatal("committed grant lost")
	}
	if _, e := empty.save(path, empty); !errors.Is(e, conflict) {
		t.Fatal("incorrect revision accepted")
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := readStartup(path); e == nil {
		t.Fatal("open permissions accepted")
	}
	if e := os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	off, e := empty.save(path, saved)
	if e != nil || off.Role != "" || off.revision() == "initial" || off.Token == saved.Token {
		t.Fatal("cancel")
	}
	if _, e := testGrant().save(path, saved); e == nil {
		t.Fatal("old grant replaced stop")
	}
	data := off.encode()
	for _, bad := range [][]byte{data[:len(data)/2], bytes.Replace(data, []byte(off.Token), []byte(strings.Repeat("f", 32)), 1), append(data, ' ')} {
		if e := os.WriteFile(path, bad, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := readStartup(path); e == nil {
			t.Fatal("damaged record accepted")
		}
	}
	if _, e := retireInvalid(path, false); e == nil {
		t.Fatal("reset without guard")
	}
	cleared, err := retireInvalid(path, true)
	if err != nil || cleared.Role != "" || cleared.revision() == "initial" || StartupGuardRequired(dir) || StartupPendingAt(dir) {
		t.Fatal("damaged record recovery")
	}
	if _, e := retireInvalid(path, true); e == nil {
		t.Fatal("reset valid record")
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(path+".aborted", path); e != nil {
		t.Fatal(e)
	}
	if _, e := testGrant().save(path, empty); e == nil {
		t.Fatal("followed symlink")
	}
}
