package pathpolicy

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func testReserve() ReservePolicy {
	return ReservePolicy{Generation: 7, Scope: "server", Family: 4, Protocol: "tcp", Order: []ReserveTarget{{"alpha", Proxy}, {"beta", Proxy}},
		Down: 2, Up: 3, TTL: 5000, Cooldown: 5000, Return: "prefer"}
}

func testRound(seq uint64, a, b string) ReserveEvent {
	return ReserveEvent{Seq: seq, At: int64(seq) * 1000, Generation: 7, Family: 4, Protocol: "tcp", Action: "sample", Sampled: int64(seq) * 1000, States: map[string]string{"alpha": a, "beta": b}}
}

func testAction(seq uint64, op string) ReserveEvent {
	return ReserveEvent{Seq: seq, At: int64(seq) * 1000, Generation: 7, Action: op}
}

func expectSeries(t *testing.T, p ReservePolicy, events []ReserveEvent, want string) ReserveTrace {
	t.Helper()
	r, err := ReplayReserves(p, events)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ReplayReserves(p, events)
	if err != nil || !reflect.DeepEqual(r, again) {
		t.Fatal("not deterministic")
	}
	series := ""
	for _, f := range r.Frames {
		switch f.Selected {
		case noPath:
			series += "-"
		case "alpha":
			series += "a"
		case "beta":
			series += "b"
		default:
			t.Fatal("unlisted", f)
		}
		if f.Selected != noPath && (f.FreshUntil <= f.At || f.Until > 0 && f.FreshUntil > f.Until) {
			t.Fatal("expired", f)
		}
	}
	if series != want {
		t.Fatalf("got %s, want %s: %+v", series, want, r.History)
	}
	return r
}

func TestReserveDeadlines(t *testing.T) {
	p := testReserve()
	events := []ReserveEvent{}
	for i := uint64(1); i <= 11; i++ {
		a := "up"
		if i == 4 || i == 5 {
			a = "down"
		}
		events = append(events, testRound(i, a, "up"))
	}
	// A late delivery is not a new successful measurement after the pause.
	events[9].Sampled = 9999
	r := expectSeries(t, p, events, "--aabbbbbba")
	want := []ReserveTransition{{3, 3000, noPath, "alpha", "confirmed"}, {5, 5000, "alpha", "beta", "failed_over"}, {11, 11000, "beta", "alpha", "preferred_recovered"}}
	if !reflect.DeepEqual(r.History, want) {
		t.Fatal(r.History)
	}
	p.Return = "sticky"
	events = append(events, testRound(12, "up", "down"), testRound(13, "up", "down"))
	expectSeries(t, p, events, "--aabbbbbbbba")
}

func TestReserveFailClosed(t *testing.T) {
	p := testReserve()
	s := func(i uint64) ReserveEvent { return testRound(i, "up", "up") }
	events := []ReserveEvent{s(1), s(2), s(3), testRound(4, "down", "unknown"), testRound(5, "down", "up"), testRound(6, "down", "up"), testRound(7, "down", "up")}
	r := expectSeries(t, p, events, "--aa--b")
	if r.History[1].Reason != "no_confirmed_path" {
		t.Fatal(r.History)
	}
	// One failure followed by silence must not extend the last success.
	r = expectSeries(t, p, []ReserveEvent{s(1), s(2), s(3), testRound(4, "down", "unknown"), testAction(8, "tick"), s(9), s(10), s(11)}, "--aa---a")
	if r.Frames[3].FreshUntil != 8000 || r.History[1].Reason != "expired" {
		t.Fatal(r)
	}
	events = []ReserveEvent{s(1), s(2), s(3), testRound(4, "unknown", "unknown"), testRound(5, "unknown", "unknown"), testAction(8, "tick")}
	expectSeries(t, p, events, "--aaa-")
}

func TestReserveReplayAndRestart(t *testing.T) {
	p := testReserve()
	a := testRound(1, "up", "up")
	b := testRound(2, "up", "up")
	b.Sampled = 1000
	c := testRound(3, "up", "up")
	c.Generation = 6
	d := testRound(4, "up", "up")
	d.At, d.Sampled = 1200, 1100
	r := expectSeries(t, p, []ReserveEvent{a, a, b, c, d, testRound(5, "up", "up"), testRound(6, "up", "up")}, "------a")
	for i, reason := range []string{"awaiting_probes", "duplicate", "stale_sample", "old_generation", "old_time"} {
		if r.Frames[i].Status != reason {
			t.Fatal(i, r.Frames)
		}
	}
	e := testRound(5, "up", "up")
	e.Sampled = 3900
	r = expectSeries(t, p, []ReserveEvent{a, testRound(2, "up", "up"), testRound(3, "up", "up"), testAction(4, "restart"), e, testRound(6, "up", "up")}, "--a---")
	if r.Frames[4].Status != "stale_sample" {
		t.Fatal(r)
	}
}

func TestReserveManual(t *testing.T) {
	p := testReserve()
	pin := testAction(1, "pin")
	pin.Target, pin.Until = "beta", 5000
	events := []ReserveEvent{pin, testRound(2, "up", "up"), testRound(3, "up", "up"), testRound(4, "up", "up"), testAction(5, "tick"), testRound(6, "up", "up")}
	r := expectSeries(t, p, events, "---b-a")
	if r.Frames[3].FreshUntil != 5000 || r.History[1].Reason != "pin_expired" {
		t.Fatal(r)
	}
	pin.Target = "unknown"
	if _, err := ReplayReserves(p, []ReserveEvent{pin}); err == nil {
		t.Fatal("invalid pin")
	}
}

func TestReservePolicyAndWire(t *testing.T) {
	for _, change := range []func(*ReservePolicy){
		func(p *ReservePolicy) { p.Order[1].ID = "alpha" },
		func(p *ReservePolicy) { p.Order[0].ID = "block" },
		func(p *ReservePolicy) { p.Order[0].ID = "https://address.test" },
		func(p *ReservePolicy) { p.Down = 11 },
		func(p *ReservePolicy) { p.Return = "immediate" },
		func(p *ReservePolicy) { p.Order[1].Kind = Direct },
		func(p *ReservePolicy) { p.Scope = "route"; p.Order[0].Kind = Assisted },
	} {
		p := testReserve()
		change(&p)
		if p.validate() {
			t.Fatal(p)
		}
	}
	p := testReserve()
	p.Scope, p.AllowDirect, p.Order[1].Kind = "route", true, Direct
	if !p.validate() {
		t.Fatal("explicit direct")
	}
	raw, _ := json.Marshal(map[string]any{"policy": p, "events": []ReserveEvent{testRound(1, "up", "up")}})
	if _, err := SimulateReserves(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{string(raw) + "{}", strings.Repeat(" ", 65536) + string(raw),
		strings.Replace(string(raw), "\"events\"", "\"events\":[],\"events\"", 1),
		strings.Replace(string(raw), "\"seq\"", "\"Seq\"", 1),
		strings.Replace(string(raw), "\"seq\"", "\"other\":0,\"seq\"", 1)} {
		if _, err := SimulateReserves(strings.NewReader(s)); err == nil {
			t.Fatal("invalid input")
		}
	}
}
