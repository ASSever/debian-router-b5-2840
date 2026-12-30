package network

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

var errGroup = errors.New("invalid_group_reserve")

type groupRequest struct {
	Action      string         `json:"action"`
	Generation  uint64         `json:"generation,omitempty"`
	Feed        string         `json:"feed,omitempty"`
	Certificate string         `json:"certificate,omitempty"`
	Profile     *proxy.Profile `json:"profile,omitempty"`
	Group       string         `json:"group,omitempty"`
	Member      int            `json:"member,omitempty"`
}

type groupSession struct {
	panel                                 *reservePanel
	probed                                int64
	mu                                    sync.Mutex
	origin                                time.Time
	catalog                               proxy.Subscription
	profile                               proxy.Profile
	name                                  string
	order                                 []int
	workers                               map[int]*groupWorker
	roots                                 *x509.CertPool
	generation, policy, rounds, discarded uint64
	discardedSuccess                      uint64
	manual                                int
	cursor                                *pathpolicy.ReserveCursor
	frame                                 pathpolicy.ReserveFrame
	last                                  map[int][4]string
	history                               []pathpolicy.ReserveTransition
}

func (s *groupSession) now() int64 { return 1 + time.Since(s.origin).Milliseconds() }
func memberKey(id int) string      { return "s" + strconv.Itoa(id) }
func (s *groupSession) selected() int {
	if s.frame.FreshUntil <= s.now() || s.panel != nil && s.panel.expired(s.now()) {
		return 0
	}
	for _, id := range s.order {
		if s.workers[id].live() && s.frame.Selected == memberKey(id) && (s.manual == 0 || s.manual == id) {
			return id
		}
	}
	return 0
}

func (s *groupSession) reset() {
	p := pathpolicy.ReservePolicy{Generation: s.generation, Scope: "server", Family: 4, Protocol: "tcp", Down: 2, Up: 3, TTL: healthTTL.Milliseconds(), Cooldown: 10000, Return: "prefer"}
	if s.panel != nil {
		s.panel.settings.configure(&p)
	}
	for _, id := range s.order {
		p.Order = append(p.Order, pathpolicy.ReserveTarget{ID: memberKey(id), Kind: pathpolicy.Proxy})
	}
	s.policy = s.generation
	s.cursor, _ = pathpolicy.NewReserveCursor(p)
	s.frame = pathpolicy.ReserveFrame{Selected: "block", Status: "awaiting_probes"}
	s.last = nil
	s.probed = 0
}

func (s *groupSession) observe(r groupObservation) {
	if r.generation != s.generation {
		s.discarded++
		for _, v := range r.outcomes {
			if v == [4]string{"ok", "ok", "ok", "ok"} {
				s.discardedSuccess++
			}
		}
		return
	}
	s.rounds++
	s.last = r.outcomes
	s.probed = r.start
	states := map[string]string{}
	for _, id := range s.order {
		value := "down"
		// The TCP4 decision has a stricter admission predicate: all four
		// capabilities must agree. A TCP success never grants UDP on its own.
		if w := s.workers[id]; w.live() && (s.manual == 0 || s.manual == id) && r.outcomes[id] == [4]string{"ok", "ok", "ok", "ok"} {
			value = "up"
		}
		states[memberKey(id)] = value
	}
	e := pathpolicy.ReserveEvent{Seq: s.rounds, At: s.now(), Generation: s.policy, Action: "sample", Sampled: r.start, Protocol: "tcp", Family: 4, States: states}
	f, err := s.cursor.Step(e)
	if err != nil {
		s.reset()
		return
	}
	if f.Selected != s.frame.Selected {
		s.history = append(s.history, pathpolicy.ReserveTransition{Seq: e.Seq, At: f.At, From: s.frame.Selected, To: f.Selected, Reason: f.Status})
		if len(s.history) > 32 {
			s.history = s.history[1:]
		}
	}
	s.frame = f
}

func (s *groupSession) remove(id int) {
	w := s.workers[id]
	delete(s.workers, id)
	w.stop()
}

// Only the detached session catalog is edited. Persistent ProfileManager
// and its ErrServerInUse contract remain untouched. Removal drops the
// runtime grant before publication. New credentials require a new session.
func (s *groupSession) update(feed string) string {
	sub, err := proxy.Parse(feed)
	if err != nil || sub.Report.Rejected != 0 || len(sub.Servers) > 16 {
		return "subscription_error"
	}
	source := ""
	if len(s.catalog.Report.Sources) != 0 {
		source = s.catalog.Report.Sources[0].ID
	}
	next, err := s.catalog.EditSource(source, "Reserve", &sub, proxy.Profile{})
	if err != nil {
		return "subscription_error"
	}
	changed := false
	for id := range s.workers {
		if !slices.ContainsFunc(next.Servers, func(v proxy.Server) bool { return v.Line == id }) {
			s.remove(id)
			changed = changed || slices.Contains(s.order, id)
		}
	}
	s.catalog = next
	s.generation++
	if changed {
		s.reset()
		return "member_removed"
	}
	// Already committed choices keep their original, unextended lease on a
	// reorder. An in-flight sample still belongs to the old catalog epoch.
	return "updated"
}

func (s *groupSession) start(q groupRequest) string {
	p := *q.Profile
	if s.name != "" || p.Default != "block" || p.SubscriptionID == "" || p.SubscriptionID != s.catalog.Report.ID || len(p.Groups) > 8 || len(q.Certificate) > 16384 {
		return "invalid_profile"
	}
	for _, r := range p.Rules {
		if r.Match != "cidr" || r.Target == "direct" {
			return "invalid_profile"
		}
	}
	bound, err := s.catalog.BindProfile(p)
	if err != nil {
		return "invalid_profile"
	}
	ids := map[int]bool{}
	var order []int
	for _, g := range bound.Groups {
		for _, id := range g.Members {
			ids[id] = true
		}
		if g.Name == q.Group && len(g.Members) == 2 {
			order = []int{g.Selected}
			for _, id := range g.Members {
				if id != g.Selected {
					order = append(order, id)
				}
			}
		}
	}
	for _, g := range bound.Groups {
		if g.Name != q.Group && (len(g.Members) != 1 || slices.Contains(order, g.Selected)) {
			return "invalid_profile"
		}
	}
	if len(ids) > 3 || len(order) != 2 {
		return "invalid_profile"
	}
	change := proxy.ProfileChange{Profile: bound}
	hosts := map[string]bool{}
	for _, srv := range s.catalog.Servers {
		if ids[srv.Line] {
			if hosts[srv.Host] {
				return "invalid_profile"
			}
			hosts[srv.Host] = true
			change.Servers = append(change.Servers, srv)
		}
	}
	roots := x509.NewCertPool()
	if _, err := proxy.CompileProfile(change); err != nil || !roots.AppendCertsFromPEM([]byte(q.Certificate)) {
		return "invalid_profile"
	}
	workers := map[int]*groupWorker{}
	for _, srv := range change.Servers {
		w, err := launchGroupWorker(srv, q.Certificate)
		if err != nil {
			for _, prev := range workers {
				prev.stop()
			}
			return "transport_error"
		}
		workers[srv.Line] = w
	}
	s.profile, s.name, s.order, s.roots, s.workers = bound, q.Group, order, roots, workers
	s.generation++
	s.reset()
	return "started"
}

func (s *groupSession) apply(q groupRequest) string {
	if s.panel != nil && (q.Action == "manual" || q.Action == "auto") {
		return "panel_only"
	}
	if q.Action == "status" {
		return "status"
	}
	if q.Generation != s.generation {
		return "conflict"
	}
	switch q.Action {
	case "update":
		return s.update(q.Feed)
	case "start":
		return s.start(q)
	case "revoke":
		if !slices.Contains(s.order, q.Member) || s.workers[q.Member] == nil {
			return "unknown_member"
		}
		s.remove(q.Member)
	case "manual":
		if !slices.Contains(s.order, q.Member) || !s.workers[q.Member].live() {
			return "unknown_member"
		}
		s.manual = q.Member
	case "auto":
		if s.name == "" {
			return "invalid_profile"
		}
		s.manual = 0
	}
	s.generation++
	s.reset()
	return q.Action
}

func (s *groupSession) status(code string) any {
	selected := s.selected()
	reason := "active"
	if selected == 0 {
		reason = "no_reserve"
	}
	if s.manual != 0 {
		reason = "manual"
	}
	members := []int{}
	for _, srv := range s.catalog.Servers {
		members = append(members, srv.Line)
	}
	live := []int{}
	for _, id := range s.order {
		if s.workers[id].live() {
			live = append(live, id)
		}
	}
	return map[string]any{"result": code, "generation": s.generation, "revision": s.catalog.Report.ID, "members": members,
		"state": reason, "group": s.name, "order": s.order, "manual": s.manual, "live": live, "applied": selected,
		"now_ms": s.now(), "rounds": s.rounds, "discarded": s.discarded, "discarded_success": s.discardedSuccess, "outcomes": s.last, "decision": s.frame,
		"history": s.history, "profile_hash": s.profile.ETag()}
}

func decodeGroup(raw []byte) (groupRequest, bool) {
	var q, allowed groupRequest
	if json.Unmarshal(raw, &q) != nil {
		return allowed, false
	}
	allowed.Action = q.Action
	if q.Action != "status" {
		allowed.Generation = q.Generation
	}
	switch q.Action {
	case "status", "auto":
	case "update":
		allowed.Feed = q.Feed
	case "revoke", "manual":
		allowed.Member = q.Member
	case "start":
		if q.Profile == nil || q.Group == "" {
			return allowed, false
		}
		allowed.Profile, allowed.Group, allowed.Certificate = q.Profile, q.Group, q.Certificate
	default:
		return allowed, false
	}
	canonical, err := json.Marshal(allowed)
	a, b := jsontext.Value(raw), jsontext.Value(canonical)
	return q, err == nil && a.Canonicalize() == nil && b.Canonicalize() == nil && bytes.Equal(a, b)
}

// GroupReserve is an opt-in, private stdio session, never a service on the
// initial network. The event loop is the only publisher of new decisions.
func GroupReserve(in io.Reader, out io.Writer) error {
	return runGroupReserve(in, out, false)
}

func GroupReservePanel(in io.Reader, out io.Writer) error { return runGroupReserve(in, out, true) }

func runGroupReserve(in io.Reader, out io.Writer, panel bool) error {
	if os.Geteuid() != 0 || !healthNamespace("b5-reserve") {
		return errGroup
	}
	s := &groupSession{origin: time.Now()}
	closeAll, err := s.listeners()
	if err != nil {
		return errGroup
	}
	defer closeAll()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for id := range s.workers {
			s.remove(id)
		}
	}()
	var calls <-chan reserveCall
	var deadlines <-chan time.Time
	if panel {
		s.panel = newReservePanel()
		queue, closePanel, err := openReservePanel()
		if err != nil {
			return err
		}
		defer closePanel()
		calls = queue
		clock := time.NewTicker(250 * time.Millisecond)
		defer clock.Stop()
		deadlines = clock.C
	}
	requests := make(chan string)
	go func() {
		defer close(requests)
		scan := bufio.NewScanner(in)
		scan.Buffer(nil, 512<<10)
		for scan.Scan() {
			requests <- scan.Text()
		}
	}()
	ready := make(chan groupObservation, 1)
	ticks := time.NewTicker(healthPeriod)
	defer ticks.Stop()
	busy := false
	enc := json.NewEncoder(out)
	for {
		select {
		case <-deadlines:
			s.mu.Lock()
			s.releaseExpired()
			s.mu.Unlock()
		case c := <-calls:
			s.mu.Lock()
			c.result <- s.handlePanel(c.request)
			s.mu.Unlock()
		case raw, ok := <-requests:
			if !ok {
				return nil
			}
			q, valid := decodeGroup([]byte(strings.TrimSpace(raw)))
			if !valid {
				return errGroup
			}
			s.mu.Lock()
			code := s.apply(q)
			snapshot := s.status(code)
			s.mu.Unlock()
			if enc.Encode(snapshot) != nil {
				return errGroup
			}
		case <-ticks.C:
			if s.name != "" && !busy {
				busy = true
				obs := groupObservation{s.generation, s.now(), map[int][4]string{}}
				participants := maps.Clone(s.workers)
				maps.DeleteFunc(participants, func(id int, _ *groupWorker) bool { return !slices.Contains(s.order, id) })
				go obs.collect(participants, s.roots, ready)
			}
		case obs := <-ready:
			busy = false
			s.mu.Lock()
			s.observe(obs)
			s.mu.Unlock()
		}
	}
}
