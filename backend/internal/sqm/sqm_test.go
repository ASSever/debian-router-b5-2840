package sqm

import (
	"strings"
	"testing"
)

func TestSQMLimits(t *testing.T) {
	for _, mode := range []string{"cake", "fq_codel"} {
		p := Profile{Mode: mode, Up: 256, Down: 2500000, Overhead: 128}
		if !(Change{Revision: strings.Repeat("a", 64), Profile: &p}).Valid() {
			t.Fatal(mode)
		}
		for _, bad := range []Profile{{Mode: "sh", Up: 512, Down: 512}, {Mode: mode, Up: 0, Down: 512}, {Mode: mode, Up: 500, Down: 2500001}, {Mode: mode, Up: 500, Down: 500, Overhead: 129}} {
			if bad.Valid() {
				t.Fatal(bad)
			}
		}
	}
}

func TestSQMClients(t *testing.T) {
	a := Client{MAC: "02:00:00:00:00:01", Up: 512, Down: 700, Priority: "high"}
	b := Client{MAC: "02:00:00:00:00:02", Up: 1000, Down: 1500, Priority: "low"}
	p := Profile{Mode: "fq_codel", Up: 1000, Down: 1500, Clients: []Client{a, b}}
	if !p.Valid() || p.lanes(0)[1].rate != 512 || p.lanes(1)[1].ceil != 700 || p.lanes(0)[1].prio >= p.lanes(0)[2].prio {
		t.Fatal(p)
	}
	for _, mac := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:00:00:00:02", "bad", a.MAC} {
		b.MAC = mac
		p.Clients[1] = b
		if p.Valid() {
			t.Fatal(mac)
		}
	}
	p.Clients = []Client{a}
	p.Mode = "cake"
	if p.Valid() {
		t.Fatal("cake")
	}
	p.Mode = "fq_codel"
	for _, bad := range []Client{{a.MAC, 1001, 500, "normal"}, {a.MAC, 500, 1501, "normal"}, {a.MAC, 0, 500, "normal"}, {a.MAC, 500, 500, "urgent"}} {
		p.Clients[0] = bad
		if p.Valid() {
			t.Fatal(bad)
		}
	}
}
