package network

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

func TestGroupReservePanelRequest(t *testing.T) {
	for _, raw := range []string{`{}`, `{"action":"direct"}`, `{"action":"read","extra":false}`, `{"action":"read","action":"read"}`, `{"Action":"read"}`, `{"action":"read"}{}`, `{"action":"read"}` + strings.Repeat(" ", 4096), `{"action":"pin","member":"direct"}`, `{"action":"pin","revision":"1234567890123456","member":1,"seconds":30}`, `{"action":"pin","revision":"1234567890123456","member":1,"seconds":999,"confirm":true}`} {
		for _, write := range []bool{false, true} {
			if _, ok := DecodeReserveRequest(strings.NewReader(raw), write); ok {
				t.Fatal(raw)
			}
		}
	}
}
func TestGroupReservePanel(t *testing.T) {
	s := groupSession{name: "alpha", origin: time.Now().Add(-time.Second), generation: 1, panel: newReservePanel(), order: []int{41, 42}, workers: map[int]*groupWorker{41: {done: make(chan struct{})}, 42: {done: make(chan struct{})}, 43: {done: make(chan struct{})}}}
	s.reset()
	send := func(q ReserveRequest, expected string) *ReserveState {
		t.Helper()
		raw, _ := json.Marshal(q)
		got, ok := DecodeReserveRequest(strings.NewReader(string(raw)), q.Confirm)
		if !ok {
			t.Fatal(q.Action)
		}
		r := s.handlePanel(got)
		if r.Error != expected || (r.State == nil) != (expected != "") {
			t.Fatalf("%s: %q", q.Action, r.Error)
		}
		return r.State
	}
	read := func() *ReserveState { return send(ReserveRequest{Action: "read"}, "") }
	st := read()
	if st.Applied != 0 || st.Probed != 0 || len(st.History) != 0 {
		t.Fatal("old result")
	}
	settings := ReserveSettings{42, 2, 2, 12, "prefer"}
	q := ReserveRequest{Action: "review", Revision: st.Revision, Settings: &settings}
	preview := send(q, "")
	if len(preview.Preview) != 4 || preview.Preview[1].To != "s41" || preview.Preview[3].To != "block" || read().Revision != st.Revision || s.order[0] != 41 {
		t.Fatal("preview")
	}
	q.Action, q.Confirm, q.Expires, q.Receipt = "save", true, preview.Expires, preview.Receipt
	q.Expires++
	send(q, "reserve_conflict")
	q.Expires--
	settings.Up++
	send(q, "reserve_conflict")
	settings.Up--
	st = send(q, "")
	if send(q, "").Revision != st.Revision || st.Settings != settings || st.Order[0] != 42 || s.generation != 2 {
		t.Fatal("commit")
	}
	mirror := []pathpolicy.ReserveEvent{}
	ok := [4]string{"ok", "ok", "ok", "ok"}
	result := [4]string{"no_reply", "ok", "ok", "ok"}
	for i := 1; i <= 4; i++ {
		r := groupObservation{generation: s.generation, start: int64(i), outcomes: map[int][4]string{41: ok, 42: ok}}
		v := "up"
		if i > 2 {
			r.outcomes[42] = result
			v = "down"
		}
		s.observe(r)
		mirror = append(mirror, pathpolicy.ReserveEvent{Seq: uint64(i), At: s.frame.At, Sampled: r.start, Generation: 2, Action: "sample", Family: 4, Protocol: "tcp", States: map[string]string{"s41": "up", "s42": v}})
	}
	trace, err := pathpolicy.ReplayReserves(pathpolicy.ReservePolicy{Generation: 2, Scope: "server", Family: 4, Protocol: "tcp", Order: []pathpolicy.ReserveTarget{{ID: "s42", Kind: pathpolicy.Proxy}, {ID: "s41", Kind: pathpolicy.Proxy}}, Down: 2, Up: 2, TTL: 15000, Cooldown: 12000, Return: "prefer"}, mirror)
	st = read()
	if err != nil || len(st.History) != 2 || len(trace.History) != 2 || st.History[1] != trace.History[1] || st.History[0] != trace.History[0] || st.Applied != 41 || st.PauseUntil <= st.Now {
		t.Fatal("divergent history")
	}
	pin := ReserveRequest{Action: "pin", Revision: st.Revision, Member: 43, Seconds: 15, Confirm: true}
	send(pin, "reserve_conflict")
	pin.Member = 41
	st = send(pin, "")
	if st.Applied != 0 || st.Manual != 41 || st.Outcomes != nil || st.Until <= st.Now || len(st.History) != 2 {
		t.Fatal("pin")
	}
	send(q, "reserve_conflict")
	st = send(ReserveRequest{Action: "auto", Revision: st.Revision, Confirm: true}, "")
	if st.Manual != 0 || st.Probed != 0 || st.Applied != 0 || st.Change != "auto" {
		t.Fatal("recheck")
	}
	pin.Revision = st.Revision
	st = send(pin, "")
	s.origin = s.origin.Add(-16 * time.Second)
	if s.selected() != 0 {
		t.Fatal("expired pin")
	}
	s.releaseExpired()
	if read().Manual != 0 || read().Revision == st.Revision || read().Change != "expired" {
		t.Fatal("expiry")
	}
	pin.Revision = read().Revision
	delete(s.workers, 41)
	send(pin, "reserve_conflict")
	s.panel = newReservePanel()
	if read().Revision == pin.Revision {
		t.Fatal("restart reused revision")
	}
}
func TestGroupReservePanelReplay(t *testing.T) {
	for _, mode := range []string{"prefer", "sticky"} {
		h, err := previewGroup(ReserveSettings{41, 4, 5, 120, mode}, 42)
		if err != nil || h[0].To != "s41" || h[1].To != "s42" || h[len(h)-1].To != "block" || (mode == "prefer") != (len(h) == 4) {
			t.Fatal(mode, h, err)
		}
	}
}
