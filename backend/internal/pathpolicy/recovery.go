package pathpolicy

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Recovery is opt-in. Direct is never inserted as an implicit fallback.
type Recovery struct {
	Order      []Kind `json:"order"`
	ServerName string `json:"server_name"`
	Fail       string `json:"fail"`
	Return     string `json:"return"`
	Down       int    `json:"down"`
	Up         int    `json:"up"`
	Interval   int    `json:"interval_seconds"`
	Cooldown   int    `json:"cooldown_seconds"`
}

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func (c Recovery) Validate() error {
	bad := errors.New("invalid_recovery_policy")
	if len(c.Order) < 2 || len(c.Order) > 3 || c.Down < 1 || c.Down > 10 || c.Up < 1 || c.Up > 10 || c.Interval < 1 || c.Interval > 60 || c.Cooldown < 1 || c.Cooldown > 300 ||
		(c.Fail != "block" && c.Fail != "hold") || (c.Return != "prefer" && c.Return != "sticky") {
		return bad
	}
	if _, err := netip.ParseAddr(c.ServerName); err == nil || len(c.ServerName) > 253 || !strings.Contains(c.ServerName, ".") {
		return bad
	}
	for _, part := range strings.Split(c.ServerName, ".") {
		if !label.MatchString(part) {
			return bad
		}
	}
	for i, path := range c.Order {
		if (path != Proxy && path != Direct && path != Assisted) || slices.Contains(c.Order[:i], path) {
			return bad
		}
	}
	return nil
}

type Sample map[Kind]bool

type Event struct {
	At       time.Time `json:"at"`
	Revision string    `json:"revision"`
	From     Kind      `json:"from"`
	To       Kind      `json:"to"`
	Reason   string    `json:"reason"`
}

type Coordinator struct {
	Policy   Recovery  `json:"policy"`
	Revision string    `json:"revision"`
	Selected Kind      `json:"new_flows"`
	Last     Sample    `json:"last_probe"`
	At       time.Time `json:"sampled_at"`
	History  []Event   `json:"history"`
	streak   map[Kind]int
	changed  time.Time
	resume   Kind
}

func (s *Coordinator) selectPath(now time.Time, next Kind, why string) {
	s.History = append(s.History, Event{now.UTC(), s.Revision, s.Selected, next, why})
	if len(s.History) > 32 {
		s.History = s.History[len(s.History)-32:]
	}
	s.Selected = next
	s.changed = now
}

// Never import old health as current evidence. Only a sticky preference
// for the same policy may survive a clean restart and it must pass again.
func (s *Coordinator) Reset(now time.Time, rev string, c Recovery) {
	s.resume = ""
	if c.Return == "sticky" && s.Revision == rev && slices.Contains(c.Order, s.Selected) {
		s.resume = s.Selected
	}
	s.Revision, s.Policy = rev, c
	s.Last, s.At, s.streak = nil, time.Time{}, map[Kind]int{}
	s.selectPath(now, Block, "awaiting_probes")
}

func (s *Coordinator) Observe(now time.Time, rev string, health Sample) bool {
	if rev != s.Revision {
		return false
	}
	c := s.Policy
	s.At, s.Last = now.UTC(), health
	best := Block
	for _, k := range c.Order {
		if health[k] {
			s.streak[k] = min(c.Up, max(0, s.streak[k])+1)
		} else {
			s.streak[k] = max(-c.Down, min(0, s.streak[k])-1)
		}
		if best == Block && s.streak[k] >= c.Up {
			best = k
		}
	}
	old := s.Selected
	switch {
	case old == Block:
		if s.resume != "" && s.streak[s.resume] >= c.Up {
			best = s.resume
		}
		if best != Block {
			s.selectPath(now, best, "confirmed")
			s.resume = ""
		}
	case s.streak[old] <= -c.Down:
		if best != Block {
			s.selectPath(now, best, "failed_over")
		} else if c.Fail == "block" {
			s.selectPath(now, Block, "no_confirmed_path")
		}
	case c.Return == "prefer" && best != Block && slices.Index(c.Order, best) < slices.Index(c.Order, old) && now.Sub(s.changed) >= time.Duration(c.Cooldown)*time.Second:
		s.selectPath(now, best, "preferred_recovered")
	}
	return true
}
