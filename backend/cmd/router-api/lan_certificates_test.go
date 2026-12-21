package main

import (
	"context"
	"crypto/tls"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLANTrial(t *testing.T) {
	c, e := openLANCertificates(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	previous := c.original
	c.trial = &lanIdentity{id: "candidate"}
	c.started = time.Now()
	c.until = c.started.Add(time.Minute)
	r := httptest.NewRequest("POST", "https://router.home.arpa/", nil)
	r.TLS = &tls.ConnectionState{ServerName: "router.home.arpa"}
	for _, req := range []time.Time{c.started, c.started.Add(-time.Second)} {
		if c.change("confirm", r.WithContext(context.WithValue(r.Context(), acceptedLAN{}, req))) != 409 {
			t.Fatal("old connection confirmed")
		}
	}
	if c.active() == previous {
		t.Fatal("missing trial")
	}
	c.until = time.Now().Add(-time.Second)
	if c.active() != previous || c.trial != nil {
		t.Fatal("trial not expired")
	}
	if _, err := readIdentity(c.file); !os.IsNotExist(err) {
		t.Fatal("persisted without confirmation")
	}
}

func TestLANRestrictions(t *testing.T) {
	for _, s := range []string{"::/64", "::1/64", "fe80::1/64", "2001:db8::1/0", "192.0.2.1/24", "2001:db8::/64", "::ffff:192.0.2.1/64"} {
		if optionalIPv6(s).IsValid() {
			t.Fatal(s)
		}
	}
	if !optionalIPv6("2001:db8::1/64").IsValid() {
		t.Fatal("global rejected")
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "bad")
	if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := privateInput(path, 100); err == nil {
		t.Fatal("public input")
	}
	if err := os.Symlink(path, path+"-link"); err != nil {
		t.Fatal(err)
	}
	if _, err := privateInput(path+"-link", 100); err == nil {
		t.Fatal("link")
	}
}
