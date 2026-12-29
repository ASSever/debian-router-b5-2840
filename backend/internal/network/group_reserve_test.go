package network

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

func TestGroupReserveStableUpdate(t *testing.T) {
	s := groupSession{origin: time.Now()}
	a := "hy2://one@198.18.11.2:24197?sni=proxy.lab.test"
	b := "hy2://two@198.18.12.2:24197?sni=proxy.lab.test"
	if s.update(a+"#same\n"+b+"#same") != "updated" {
		t.Fatal("import")
	}
	x, y := s.catalog.Servers[0].Line, s.catalog.Servers[1].Line
	rev := s.catalog.Report.ID
	if s.update(b+"\ninvalid") != "subscription_error" || s.catalog.Report.ID != rev {
		t.Fatal("partial feed")
	}
	if s.update(b+"#changed\n"+a) != "updated" || s.catalog.Servers[0].Line != y || s.catalog.Servers[1].Line != x {
		t.Fatal("order")
	}
	if s.update(strings.Replace(a, "one", "other", 1)+"\n"+b) != "updated" || s.catalog.Servers[0].Line == x {
		t.Fatal("replacement inherited ID")
	}
	data, _ := json.Marshal(s.status("ok"))
	if strings.Contains(string(data), "hy2") || strings.Contains(string(data), "other") {
		t.Fatal("leak")
	}
	if s.apply(groupRequest{Action: "revoke", Member: y, Generation: 1}) != "conflict" {
		t.Fatal("stale")
	}
}

func TestGroupReserveDecision(t *testing.T) {
	s := groupSession{origin: time.Now().Add(-time.Second), generation: 1, order: []int{41, 42}, workers: map[int]*groupWorker{41: {done: make(chan struct{})}, 42: {done: make(chan struct{})}}}
	s.reset()
	ok := [4]string{"ok", "ok", "ok", "ok"}
	r := groupObservation{generation: 1, outcomes: map[int][4]string{41: ok, 42: ok}}
	for i := int64(1); i <= 3; i++ {
		r.start = i
		s.observe(r)
	}
	if s.selected() != 41 {
		t.Fatal("primary")
	}
	r.outcomes[41] = [4]string{"ok", "ok", "ok", "wrong_exit"}
	for i := int64(4); i <= 5; i++ {
		r.start = i
		s.observe(r)
	}
	if s.selected() != 42 {
		t.Fatal("not all transports")
	}
	if s.apply(groupRequest{Action: "manual", Member: 41, Generation: 1}) != "manual" {
		t.Fatal("manual")
	}
	r.outcomes[41] = ok
	s.observe(r)
	if s.selected() != 0 || s.discarded != 1 || s.last != nil {
		t.Fatal("old result")
	}
	r.generation = 2
	r.outcomes[41] = [4]string{"ok", "ok", "ok", "no_reply"}
	for i := int64(6); i <= 8; i++ {
		r.start = i
		s.observe(r)
	}
	if s.selected() != 0 {
		t.Fatal("manual bypass")
	}
	r.outcomes[41] = ok
	for i := int64(9); i <= 11; i++ {
		r.start = i
		s.observe(r)
	}
	if s.selected() != 41 {
		t.Fatal("manual recovery")
	}
	s.origin = s.origin.Add(-healthTTL)
	if s.selected() != 0 {
		t.Fatal("lease")
	}
}

func TestGroupReserveStrict(t *testing.T) {
	for _, raw := range []string{`{"action":"status","member":3}`, `{"action":"status","action":"status"}`, `{"action":"manual","feed":"x"}`, `{"action":"direct"}`, `{"action":"start","profile":{},"group":"x"}`} {
		if _, ok := decodeGroup([]byte(raw)); ok {
			t.Fatal(raw)
		}
	}
	p := proxy.Profile{Default: "direct", SubscriptionID: "test"}
	s := groupSession{}
	if s.start(groupRequest{Profile: &p}) != "invalid_profile" {
		t.Fatal("direct")
	}
}
