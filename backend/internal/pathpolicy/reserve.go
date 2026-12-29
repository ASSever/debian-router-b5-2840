package pathpolicy

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"regexp"
)

// ReservePolicy describes one capability of one immutable configuration.
// IDs, not transport kinds or positions, are the keys of observations.
type ReservePolicy struct {
	Generation  uint64          `json:"generation"`
	Scope       string          `json:"scope"`
	Family      int             `json:"family"`
	Protocol    string          `json:"protocol"`
	Order       []ReserveTarget `json:"order"`
	AllowDirect bool            `json:"allow_direct"`
	Down        int             `json:"down"`
	Up          int             `json:"up"`
	TTL         int64           `json:"ttl_ms"`
	Cooldown    int64           `json:"cooldown_ms"`
	Return      string          `json:"return"`
}

type ReserveTarget struct {
	ID   string `json:"id"`
	Kind Kind   `json:"kind"`
}

// All times belong to the same caller-controlled monotonic clock. A sample
// is a complete round, not a series of independent votes for one candidate.
type ReserveEvent struct {
	Seq        uint64            `json:"seq"`
	At         int64             `json:"at_ms"`
	Generation uint64            `json:"generation"`
	Action     string            `json:"action"`
	Family     int               `json:"family,omitempty"`
	Protocol   string            `json:"protocol,omitempty"`
	Sampled    int64             `json:"sampled_ms,omitempty"`
	States     map[string]string `json:"states,omitempty"`
	Target     string            `json:"target,omitempty"`
	Until      int64             `json:"until_ms,omitempty"`
}

type ReserveTransition struct {
	Seq    uint64 `json:"seq"`
	At     int64  `json:"at_ms"`
	From   string `json:"from"`
	To     string `json:"to"`
	Reason string `json:"reason"`
}

type ReserveFrame struct {
	Seq        uint64 `json:"seq"`
	At         int64  `json:"at_ms"`
	Selected   string `json:"selected"`
	Pin        string `json:"pin,omitempty"`
	Until      int64  `json:"until_ms,omitempty"`
	FreshUntil int64  `json:"fresh_until_ms,omitempty"`
	Status     string `json:"status"`
}

type ReserveTrace struct {
	Policy  ReservePolicy       `json:"policy"`
	Frames  []ReserveFrame      `json:"frames"`
	History []ReserveTransition `json:"history"`
}

type reserveEvidence struct {
	streak         int
	last, positive int64
}

type reserveMachine struct {
	policy                           ReservePolicy
	evidence                         map[string]reserveEvidence
	seq                              uint64
	now, sampled, restarted, changed int64
	selected, pin                    string
	until                            int64
}

var reserveID = regexp.MustCompile("^[a-z][a-z0-9_-]{0,47}$")
var invalidReserve = errors.New("invalid_reserve_simulation")

const noPath = "block"
const maxReserveTime = 1 << 52

func (p ReservePolicy) validate() bool {
	if p.Generation == 0 || p.Generation > maxReserveTime || p.Scope != "route" && p.Scope != "server" ||
		p.Family != 4 && p.Family != 6 || p.Protocol != "tcp" && p.Protocol != "udp" ||
		len(p.Order) < 2 || len(p.Order) > 16 || p.Down < 1 || p.Down > 10 || p.Up < 1 || p.Up > 10 ||
		p.TTL < 1000 || p.TTL > 60000 || p.Cooldown < 1000 || p.Cooldown > 300000 ||
		p.Return != "prefer" && p.Return != "sticky" {
		return false
	}
	seen := map[string]bool{}
	for _, c := range p.Order {
		if !reserveID.MatchString(c.ID) || c.ID == noPath || seen[c.ID] {
			return false
		}
		seen[c.ID] = true
		switch c.Kind {
		case Proxy, WireGuard:
		case Direct, Assisted:
			if !p.AllowDirect || p.Scope != "route" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (m *reserveMachine) reset() {
	m.restarted = m.now
	m.sampled = 0
	m.pin, m.until = "", 0
	m.evidence = map[string]reserveEvidence{}
	for _, c := range m.policy.Order {
		m.evidence[c.ID] = reserveEvidence{}
	}
}

func (m *reserveMachine) validateEvent(e ReserveEvent) bool {
	if e.Seq == 0 || e.Seq > maxReserveTime || e.At < 1 || e.At > maxReserveTime || e.Generation == 0 || e.Generation > maxReserveTime {
		return false
	}
	if e.Action != "sample" && (e.Family != 0 || e.Protocol != "") {
		return false
	}
	switch e.Action {
	case "sample":
		if e.Family != m.policy.Family || e.Protocol != m.policy.Protocol || e.Sampled < 1 || e.Sampled > e.At || e.Target != "" || e.Until != 0 || len(e.States) != len(m.evidence) {
			return false
		}
		for id := range m.evidence {
			switch e.States[id] {
			case "up", "down", "unknown":
			default:
				return false
			}
		}
		return true
	case "pin":
		_, exists := m.evidence[e.Target]
		return exists && e.Until > e.At && e.Until-e.At <= 3600000 && e.Sampled == 0 && e.States == nil
	case "clear", "tick", "restart":
		return e.Sampled == 0 && e.States == nil && e.Target == "" && e.Until == 0
	}
	return false
}

func (m *reserveMachine) observe(e ReserveEvent) {
	m.sampled = e.Sampled
	for id, v := range m.evidence {
		if v.last+m.policy.TTL <= m.now {
			v = reserveEvidence{}
		}
		v.last = e.Sampled
		switch e.States[id] {
		case "up":
			v.streak = min(m.policy.Up, max(0, v.streak)+1)
			v.positive = e.Sampled
		case "down":
			v.streak = max(-m.policy.Down, min(0, v.streak)-1)
			if v.streak <= -m.policy.Down {
				v.positive = 0
			}
		case "unknown":
			v.streak = 0
		}
		m.evidence[id] = v
	}
}

func (m *reserveMachine) alive(id string) bool {
	v := m.evidence[id]
	return v.positive > 0 && v.positive+m.policy.TTL > m.now
}

func (m *reserveMachine) confirmed(id string) bool {
	return m.alive(id) && m.evidence[id].streak >= m.policy.Up
}

// Failure can bypass the return pause. Preference alone cannot. A pin limits
// the eligible set, never bypasses health or enables an unlisted direct path.
func (m *reserveMachine) choose() (string, string) {
	if m.pin != "" {
		if m.confirmed(m.pin) || m.pin == m.selected && m.alive(m.pin) {
			return m.pin, "pinned"
		}
		return noPath, "pin_unavailable"
	}
	best := noPath
	for _, c := range m.policy.Order {
		if m.confirmed(c.ID) {
			best = c.ID
			break
		}
	}
	if m.selected == noPath {
		if best == noPath {
			return noPath, "awaiting_probes"
		}
		return best, "confirmed"
	}
	if !m.alive(m.selected) {
		if best == noPath {
			return noPath, "no_confirmed_path"
		}
		return best, "failed_over"
	}
	if m.policy.Return == "prefer" && m.sampled-m.changed >= m.policy.Cooldown {
		for _, c := range m.policy.Order {
			if c.ID == m.selected {
				break
			}
			if c.ID == best {
				return best, "preferred_recovered"
			}
		}
	}
	return m.selected, "hold"
}

func (m *reserveMachine) advance(e ReserveEvent) (string, string) {
	if e.Action == "restart" {
		m.reset()
		return noPath, "restarted"
	}
	reason := ""
	if m.pin != "" && m.until <= m.now {
		m.pin, m.until = "", 0
		reason = "pin_expired"
	}
	if m.selected != noPath && !m.alive(m.selected) {
		reason = "expired"
	}
	if e.Action == "sample" && (e.Sampled <= m.restarted || e.Sampled <= m.sampled || e.Sampled+m.policy.TTL <= m.now) {
		if reason != "" {
			return noPath, reason
		}
		return m.selected, "stale_sample"
	}
	switch e.Action {
	case "pin":
		m.pin, m.until = e.Target, e.Until
	case "clear":
		if m.pin == "" && reason == "" {
			return m.selected, "no_pin"
		}
		m.pin, m.until = "", 0
		return noPath, "pin_cleared"
	case "tick":
		if reason != "" {
			return noPath, reason
		}
		return m.selected, "tick"
	case "sample":
		m.observe(e)
	}
	if reason != "" {
		m.selected = noPath
	}
	next, why := m.choose()
	if reason != "" && next == noPath {
		return next, reason
	}
	return next, why
}

// ReplayReserves is pure. A replay starts blocked, never from a saved decision.
// No persistent coordinator history or network resources are opened here.
func ReplayReserves(p ReservePolicy, events []ReserveEvent) (ReserveTrace, error) {
	if !p.validate() || len(events) < 1 || len(events) > 128 {
		return ReserveTrace{}, invalidReserve
	}
	m, _ := NewReserveCursor(p)
	trace := ReserveTrace{Policy: p, History: []ReserveTransition{}}
	for _, e := range events {
		old := m.selected
		f, err := m.Step(e)
		if err != nil {
			return ReserveTrace{}, err
		}
		if old != f.Selected {
			trace.History = append(trace.History, ReserveTransition{e.Seq, m.now, old, f.Selected, f.Status})
		}
		trace.Frames = append(trace.Frames, f)
	}
	return trace, nil
}

func SimulateReserves(in io.Reader) (ReserveTrace, error) {
	const size = 65536
	var input struct {
		Policy ReservePolicy  `json:"policy"`
		Events []ReserveEvent `json:"events"`
	}
	b, err := io.ReadAll(io.LimitReader(in, size+1))
	if err != nil || len(b) > size || json.Unmarshal(b, &input) != nil {
		return ReserveTrace{}, invalidReserve
	}
	raw, err := json.Marshal(input)
	a, c := jsontext.Value(b), jsontext.Value(raw)
	if err != nil || a.Canonicalize() != nil || c.Canonicalize() != nil || !bytes.Equal(a, c) {
		return ReserveTrace{}, invalidReserve
	}
	return ReplayReserves(input.Policy, input.Events)
}

// ReserveCursor consumes the same events as ReplayReserves in constant space.
// The owner serializes calls and replaces the cursor on configuration changes.
type ReserveCursor struct{ reserveMachine }

func NewReserveCursor(p ReservePolicy) (*ReserveCursor, error) {
	if !p.validate() {
		return nil, invalidReserve
	}
	p.Order = append([]ReserveTarget(nil), p.Order...)
	m := &ReserveCursor{reserveMachine{policy: p, selected: noPath}}
	m.reset()
	return m, nil
}

func (m *ReserveCursor) Step(e ReserveEvent) (ReserveFrame, error) {
	if !m.validateEvent(e) {
		return ReserveFrame{}, invalidReserve
	}
	old := m.selected
	status := "ignored"
	switch {
	case e.Generation != m.policy.Generation:
		status = "old_generation"
	case e.Seq <= m.seq:
		status = "duplicate"
	case e.At < m.now:
		status = "old_time"
	default:
		m.seq, m.now = e.Seq, e.At
		m.selected, status = m.advance(e)
		if old != m.selected {
			m.changed = m.now
		}
	}
	f := ReserveFrame{Seq: e.Seq, At: m.now, Selected: m.selected, Pin: m.pin, Until: m.until, Status: status}
	if m.selected != noPath {
		f.FreshUntil = m.evidence[m.selected].positive + m.policy.TTL
		if m.pin != "" {
			f.FreshUntil = min(f.FreshUntil, m.until)
		}
	}
	return f, nil
}
