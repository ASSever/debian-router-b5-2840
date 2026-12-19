package pathpolicy

import (
	"testing"
	"time"
)

func TestPathCoordinator(t *testing.T) {
	c := Recovery{Order: []Kind{Proxy, Direct, Assisted}, ServerName: "probe.test", Down: 2, Up: 2, Cooldown: 5, Interval: 1, Fail: "block", Return: "prefer"}
	if c.Validate() != nil {
		t.Fatal("valid policy")
	}
	for _, bad := range [][]Kind{{Direct}, {Proxy, Proxy}, {Assisted, Block}, {"shell", Direct}} {
		d := c
		d.Order = bad
		if d.Validate() == nil {
			t.Fatal(bad)
		}
	}
	var s Coordinator
	now := time.Unix(1, 0)
	s.Reset(now, "r", c)
	check := func(want Kind, paths ...Kind) {
		t.Helper()
		now = now.Add(time.Second)
		sample := Sample{}
		for _, p := range paths {
			sample[p] = true
		}
		if !s.Observe(now, "r", sample) || s.Selected != want {
			t.Fatalf("expected %s, got %+v", want, s)
		}
	}
	check(Block)
	check(Block, Proxy, Direct)
	check(Proxy, Proxy, Direct)
	check(Proxy, Direct)
	check(Proxy, Proxy, Direct)
	check(Proxy, Direct)
	check(Direct, Direct)
	for range 4 {
		check(Direct, Direct, Proxy)
	}
	check(Proxy, Direct, Proxy)
	if s.Observe(now, "old", Sample{Direct: true}) || !s.Last[Proxy] {
		t.Fatal("accepted stale probe")
	}
	check(Proxy)
	check(Block)
	check(Block, Assisted)
	check(Assisted, Assisted)
	c.Fail = "hold"
	c.Return = "sticky"
	s.Reset(now, "r", c)
	if s.Last != nil || s.Selected != Block {
		t.Fatal("replayed health")
	}
	check(Block, Proxy, Assisted)
	check(Assisted, Proxy, Assisted)
	for range 6 {
		check(Assisted, Proxy, Assisted)
	}
	check(Assisted)
	check(Assisted)
	if s.Last[Assisted] {
		t.Fatal("hold should not report success")
	}
	for range 40 {
		s.Reset(now, "other", c)
	}
	if len(s.History) != 32 {
		t.Fatal("unbounded history")
	}
}

func TestPathValidation(t *testing.T) {
	v := Recovery{Order: []Kind{Direct, Proxy}, ServerName: "ok.test", Down: 1, Up: 1, Cooldown: 1, Interval: 1, Fail: "block", Return: "prefer"}
	for _, name := range []string{"localhost", "127.0.0.1", "https://probe.test", "bad name.test", "a..test", "*.test"} {
		d := v
		d.ServerName = name
		if d.Validate() == nil {
			t.Fatal(name)
		}
	}
	for _, key := range []string{"interval", "down", "up", "cooldown", "fail", "return"} {
		d := v
		switch key {
		case "interval":
			d.Interval = 0
		case "down":
			d.Down = 11
		case "up":
			d.Up = 0
		case "cooldown":
			d.Cooldown = 301
		case "fail":
			d.Fail = "open"
		case "return":
			d.Return = "always"
		}
		if d.Validate() == nil {
			t.Fatal(key)
		}
	}
}
