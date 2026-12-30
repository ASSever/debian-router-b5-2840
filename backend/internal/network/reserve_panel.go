package network

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

// ReserveSettings exists only for this two-member, isolated group. The
// independently owned route policy and the feed cannot be edited here.
type ReserveSettings struct {
	First  int    `json:"first"`
	Down   int    `json:"down"`
	Up     int    `json:"up"`
	Pause  int    `json:"pause"`
	Return string `json:"return"`
}

func (v ReserveSettings) valid() bool {
	return v.First > 0 && v.Down >= 1 && v.Down <= 4 && v.Up >= 1 && v.Up <= 5 && v.Pause >= 1 && v.Pause <= 120 && (v.Return == "prefer" || v.Return == "sticky")
}
func (v ReserveSettings) configure(p *pathpolicy.ReservePolicy) {
	p.Down, p.Up, p.Cooldown, p.Return = v.Down, v.Up, int64(v.Pause)*1000, v.Return
}

type ReserveRequest struct {
	Action   string           `json:"action"`
	Revision string           `json:"revision,omitempty"`
	Settings *ReserveSettings `json:"settings,omitempty"`
	Confirm  bool             `json:"confirm,omitempty"`
	Receipt  string           `json:"receipt,omitempty"`
	Expires  int64            `json:"expires,omitempty"`
	Member   int              `json:"member,omitempty"`
	Seconds  int              `json:"seconds,omitempty"`
}

func DecodeReserveRequest(in io.Reader, write bool) (ReserveRequest, bool) {
	var q, allowed ReserveRequest
	raw, err := io.ReadAll(io.LimitReader(in, 4097))
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &q) != nil {
		return allowed, false
	}
	allowed.Action = q.Action
	if q.Action != "read" {
		if len(q.Revision) < 16 || len(q.Revision) > 96 {
			return allowed, false
		}
		allowed.Revision = q.Revision
	}
	if write {
		allowed.Confirm = true
	}
	switch q.Action {
	case "read":
		if write {
			return allowed, false
		}
	case "save", "review":
		if write != (q.Action == "save") || q.Settings == nil || !q.Settings.valid() {
			return allowed, false
		}
		allowed.Settings = q.Settings
		if write {
			if len(q.Receipt) != 64 || q.Expires <= 0 {
				return allowed, false
			}
			allowed.Receipt, allowed.Expires = q.Receipt, q.Expires
		}
	case "pin":
		if !write || q.Member <= 0 || q.Seconds < 15 || q.Seconds > 600 {
			return allowed, false
		}
		allowed.Member, allowed.Seconds = q.Member, q.Seconds
	case "auto":
		if !write {
			return allowed, false
		}
	default:
		return allowed, false
	}
	canonical, err := json.Marshal(allowed)
	a, b := jsontext.Value(raw), jsontext.Value(canonical)
	return q, err == nil && a.Canonicalize() == nil && b.Canonicalize() == nil && bytes.Equal(a, b)
}

type ReserveState struct {
	Revision   string                         `json:"revision"`
	Group      string                         `json:"group"`
	Sources    []string                       `json:"sources"`
	Order      []int                          `json:"order"`
	Live       []int                          `json:"live"`
	Settings   ReserveSettings                `json:"settings"`
	Now        int64                          `json:"now_ms"`
	Applied    int                            `json:"applied"`
	Manual     int                            `json:"manual"`
	Until      int64                          `json:"until_ms"`
	PauseUntil int64                          `json:"pause_until_ms"`
	Probed     int64                          `json:"probed_ms"`
	Outcomes   map[int][4]string              `json:"outcomes"`
	Decision   pathpolicy.ReserveFrame        `json:"decision"`
	History    []pathpolicy.ReserveTransition `json:"history"`
	Change     string                         `json:"change"`
	Changed    int64                          `json:"changed_ms"`
	Preview    []pathpolicy.ReserveTransition `json:"preview,omitempty"`
	Receipt    string                         `json:"receipt,omitempty"`
	Expires    int64                          `json:"expires,omitempty"`
}
type ReserveResponse struct {
	State *ReserveState `json:"state,omitempty"`
	Error string        `json:"error,omitempty"`
}
type reserveCall struct {
	request ReserveRequest
	result  chan ReserveResponse
}
type reservePanel struct {
	id, secret string
	settings   ReserveSettings
	until      int64
	change     string
	changed    int64
	committed  uint64
	lastWrite  [32]byte
}

func newReservePanel() *reservePanel {
	return &reservePanel{id: rand.Text(), secret: rand.Text(), settings: ReserveSettings{Down: 2, Up: 3, Pause: 10, Return: "prefer"}}
}
func (p *reservePanel) expired(now int64) bool { return p.until != 0 && now >= p.until }

func (s *groupSession) changePanel(action string, member int, until int64) {
	s.manual = member
	s.panel.until = until
	s.panel.change, s.panel.changed = action, s.now()
	s.generation++
	s.reset()
}
func (s *groupSession) releaseExpired() {
	if s.panel.expired(s.now()) {
		s.changePanel("expired", 0, 0)
	}
}

// The frame, journal and observations come from the same owner turn. Never
// interpret the last transition as admission to the current generation.
func (s *groupSession) panelView() *ReserveState {
	p := s.panel
	st := &ReserveState{Revision: p.id + "." + strconv.FormatUint(s.generation, 10), Group: s.name, Settings: p.settings, Now: s.now(), Applied: s.selected(), Manual: s.manual, Until: p.until, Probed: s.probed, Order: slices.Clone(s.order), Live: []int{}, Sources: []string{}, Decision: s.frame, History: append([]pathpolicy.ReserveTransition{}, s.history...), Change: p.change, Changed: p.changed}
	st.Settings.First = s.order[0]
	for _, r := range s.profile.Rules {
		if r.Target == "group:"+s.name && !slices.Contains(st.Sources, r.Source) {
			st.Sources = append(st.Sources, r.Source)
		}
	}
	for _, id := range s.order {
		if s.workers[id].live() {
			st.Live = append(st.Live, id)
		}
	}
	if st.Probed > 0 && st.Probed+healthTTL.Milliseconds() > st.Now {
		st.Outcomes = s.last
	}
	if st.Applied != 0 && st.Applied != s.order[0] && s.manual == 0 && p.settings.Return == "prefer" && len(st.History) > 0 {
		st.PauseUntil = st.History[len(st.History)-1].At + int64(p.settings.Pause)*1000
	}
	return st
}

func (p *reservePanel) sign(revision string, v ReserveSettings, expires int64) string {
	h := hmac.New(sha256.New, []byte(p.secret))
	json.NewEncoder(h).Encode([]any{revision, v, expires})
	return hex.EncodeToString(h.Sum(nil))
}

// Preview uses the same step-202 cursor as admission, with complete
// synthetic rounds. It never advances the live cursor or starts probes.
func previewGroup(v ReserveSettings, other int) ([]pathpolicy.ReserveTransition, error) {
	a, b := memberKey(v.First), memberKey(other)
	p := pathpolicy.ReservePolicy{Generation: 1, Scope: "server", Family: 4, Protocol: "tcp", TTL: healthTTL.Milliseconds(), Order: []pathpolicy.ReserveTarget{{ID: a, Kind: pathpolicy.Proxy}, {ID: b, Kind: pathpolicy.Proxy}}}
	v.configure(&p)
	var events []pathpolicy.ReserveEvent
	series := func(n int, first, second string) {
		for range n {
			seq := uint64(len(events) + 1)
			at := int64(seq) * healthPeriod.Milliseconds()
			events = append(events, pathpolicy.ReserveEvent{Seq: seq, At: at, Sampled: at, Generation: 1, Action: "sample", Family: 4, Protocol: "tcp", States: map[string]string{a: first, b: second}})
		}
	}
	series(v.Up, "up", "up")
	series(v.Down, "down", "up")
	series(max(v.Up, 1+v.Pause/3), "up", "up")
	series(v.Down, "down", "down")
	trace, err := pathpolicy.ReplayReserves(p, events)
	return trace.History, err
}

func (s *groupSession) handlePanel(q ReserveRequest) ReserveResponse {
	offline := ReserveResponse{Error: "reserve_offline"}
	conflict := ReserveResponse{Error: "reserve_conflict"}
	invalid := ReserveResponse{Error: "reserve_invalid"}
	if s.name == "" || len(s.order) != 2 {
		return offline
	}
	p := s.panel
	st := s.panelView()
	if q.Action == "read" {
		return ReserveResponse{State: st}
	}
	raw, _ := json.Marshal(q)
	digest := sha256.Sum256(raw)
	if p.committed == s.generation && digest == p.lastWrite {
		return ReserveResponse{State: st}
	}
	if q.Revision != st.Revision || p.expired(st.Now) {
		return conflict
	}
	switch q.Action {
	case "review", "save":
		if s.manual != 0 || len(st.Live) != 2 || !slices.Contains(st.Live, q.Settings.First) {
			return conflict
		}
		v := *q.Settings
		if q.Action == "review" {
			other := s.order[0]
			if v.First == other {
				other = s.order[1]
			}
			preview, err := previewGroup(v, other)
			if err != nil {
				return invalid
			}
			st.Preview = preview
			st.Expires = st.Now + 60000
			st.Receipt = p.sign(st.Revision, v, st.Expires)
			return ReserveResponse{State: st}
		}
		if q.Expires <= st.Now || !hmac.Equal([]byte(q.Receipt), []byte(p.sign(st.Revision, v, q.Expires))) {
			return conflict
		}
		if v.First != s.order[0] {
			s.order[0], s.order[1] = s.order[1], s.order[0]
		}
		p.settings = v
		s.changePanel("save", 0, 0)
	case "pin":
		if !slices.Contains(st.Live, q.Member) {
			return conflict
		}
		s.changePanel("pin", q.Member, st.Now+int64(q.Seconds)*time.Second.Milliseconds())
	case "auto":
		if s.manual == 0 {
			return conflict
		}
		s.changePanel("auto", 0, 0)
	default:
		return invalid
	}
	p.lastWrite, p.committed = digest, s.generation
	return ReserveResponse{State: s.panelView()}
}
