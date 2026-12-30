package network

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

var errFlow = errors.New("invalid_flow_reserve")

type flowPlan struct {
	Health   healthRequest `json:"health"`
	Backup   string        `json:"backup"`
	Capacity int           `json:"capacity"`
	Lifetime int           `json:"lifetime_seconds"`
}

type flowLane struct {
	policy     pathpolicy.ReservePolicy
	cursor     *pathpolicy.ReserveCursor
	frame      pathpolicy.ReserveFrame
	applied    string
	fresh      bool
	leaseUntil int64
}

type flowSession struct {
	plan         flowPlan
	origin       time.Time
	epoch, round uint64
	hold         bool
	manual       string
	lanes        []*flowLane
}

func decodeFlow(raw []byte) (flowPlan, error) {
	var p flowPlan
	if len(raw) > 96<<10 || json.Unmarshal(raw, &p) != nil || p.Capacity < 8 || p.Capacity > 4096 || p.Lifetime < 15 || p.Lifetime > 900 {
		return p, errFlow
	}
	encoded, err := json.Marshal(p)
	a, b := jsontext.Value(raw), jsontext.Value(encoded)
	if err != nil || a.Canonicalize() != nil || b.Canonicalize() != nil || !bytes.Equal(a, b) {
		return p, errFlow
	}
	h, _ := json.Marshal(p.Health)
	if _, err := decodeHealth(bytes.NewReader(h)); err != nil || !p.allowed() {
		return p, errFlow
	}
	return p, nil
}

// Re-run the exact policy for both candidate bindings. No generic fallback
// follows an unavailable executor. A guard mismatch or deny vetoes admission.
func (p flowPlan) allowed() bool {
	s := p.Health.Snapshot
	if s.Pair == nil || p.Backup != s.Pair.VPN.Profile {
		return false
	}
	c := p.Health.Clients[1]
	for family, addr := range c.Source {
		for _, proto := range []string{"tcp", "udp"} {
			s.Packet = pathpolicy.Packet{Zone: "lan", MAC: c.MAC, Source: addr.String(), Destination: p.Health.Target[family].String(), Protocol: proto, Port: flowPort}
			d := s.Decide()
			if !d.Valid || d.Target != s.Pair.Proxy.Profile || d.Reason != "selected" {
				return false
			}
			alt := s
			alt.Rules = slices.Clone(s.Rules)
			for i, r := range alt.Rules {
				if r.ID == d.Rule {
					alt.Rules[i].Profile = p.Backup
				}
			}
			d = alt.Decide()
			if !d.Valid || d.Target != p.Backup || d.Reason != "selected" {
				return false
			}
		}
	}
	return true
}

func (s *flowSession) now() int64 { return time.Since(s.origin).Milliseconds() + 1 }

func (s *flowSession) reset() error {
	s.epoch++
	s.lanes = nil
	p := s.plan.Health.Snapshot.Pair
	for _, family := range []int{4, 6} {
		for _, proto := range []string{"tcp", "udp"} {
			policy := pathpolicy.ReservePolicy{Generation: s.epoch, Scope: "route", Family: family, Protocol: proto, Order: []pathpolicy.ReserveTarget{
				{ID: p.Proxy.Profile, Kind: pathpolicy.Proxy}, {ID: p.VPN.Profile, Kind: pathpolicy.WireGuard},
			}, Up: 3, Down: 2, TTL: healthTTL.Milliseconds(), Cooldown: 10000, Return: "prefer"}
			m, err := pathpolicy.NewReserveCursor(policy)
			if err != nil {
				return err
			}
			s.lanes = append(s.lanes, &flowLane{policy: policy, cursor: m, frame: pathpolicy.ReserveFrame{Selected: "block", Status: "pending"}, applied: "block"})
		}
	}
	return nil
}

func (l *flowLane) observations(rows []healthResult, manual string) map[string]string {
	states := map[string]string{}
	for _, target := range l.policy.Order {
		states[target.ID] = "unknown"
		for _, r := range rows {
			if r.Family == l.policy.Family && r.Profile == target.ID && (r.Service == "tls" && l.policy.Protocol == "tcp" || r.Service == "echo" && l.policy.Protocol == "udp") {
				states[target.ID] = r.State
			}
		}
		if manual != "" && target.ID != manual {
			states[target.ID] = "down"
		}
	}
	return states
}

func (s *flowSession) sample() error {
	req := s.plan.Health
	start := s.now()
	var log bytes.Buffer
	if err := req.runHealth(&log); err != nil {
		return err
	}
	var initial, last healthRound
	d := json.NewDecoder(&log)
	if d.Decode(&initial) != nil || d.Decode(&last) != nil || last.State != "complete" || last.ID != initial.ID ||
		last.Generation != req.Snapshot.Pair.Generation || last.Plan != initial.Plan || len(last.Results) != 20 {
		return errHealthOwner
	}
	if _, err := healthOwner(req.Snapshot); err != nil {
		return err
	}
	at := s.now()
	if at-start >= healthTTL.Milliseconds()-500 || time.Now().UnixMilli() >= last.Expires-500 {
		return errHealthOwner
	}
	s.round++
	for _, l := range s.lanes {
		e := pathpolicy.ReserveEvent{Seq: s.round, Generation: s.epoch, Action: "sample", At: at, Sampled: start,
			Family: l.policy.Family, Protocol: l.policy.Protocol, States: l.observations(last.Results, s.manual)}
		l.fresh = e.States[req.Snapshot.Pair.Proxy.Profile] == "up"
		var err error
		l.frame, err = l.cursor.Step(e)
		if err != nil {
			return err
		}
	}
	return s.publish()
}

func (s *flowSession) restore() error {
	next := s.plan.Health.Snapshot
	p := *next.Pair
	for _, l := range s.lanes {
		if !l.fresh || l.applied != p.Proxy.Profile || l.frame.FreshUntil <= s.now()+1000 {
			return errFlow
		}
	}
	if _, err := healthOwner(next); err != nil {
		return err
	}
	p.Generation++
	next.Pair = &p
	batch, err := SeparateBatch(next)
	if err != nil {
		return err
	}
	// Require the old session and its exact policy in the same transaction.
	guard := "delete chain inet b5_pair " + s.plan.Health.Snapshot.PairWitness() + "\n"
	if err = flowCommit(guard + batch); err != nil {
		return err
	}
	_, err = healthOwner(next)
	return err
}

func (s *flowSession) status(code string) any {
	decisions := map[string]any{}
	for _, l := range s.lanes {
		key := l.policy.Protocol + strconv.Itoa(l.policy.Family)
		decisions[key] = map[string]any{"calculated": l.frame, "applied": l.applied}
	}
	return map[string]any{"state": code, "wan_hold": s.hold, "epoch": s.epoch, "round": s.round, "at_ms": s.now(), "lanes": decisions,
		"manual": s.manual, "policy": s.plan.Health.Snapshot.PairWitness()}
}

// One private, serialized input channel. Only the owner of the underlay may
// change it, between the acknowledged hold and resume. No provider settings
// are written here. Expired kernel leases close admission even on SIGKILL.
func FlowReserve(in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 || !healthNamespace("stage67-lan") {
		return errFlow
	}
	input := bufio.NewScanner(in)
	input.Buffer(nil, 96<<10)
	if !input.Scan() {
		return errFlow
	}
	plan, err := decodeFlow(input.Bytes())
	if err != nil {
		return err
	}
	s := flowSession{plan: plan, origin: time.Now()}
	if err = s.reset(); err != nil {
		return err
	}
	if _, err = healthOwner(plan.Health.Snapshot); err != nil {
		return err
	}
	if err = flowCommit(plan.setup()); err != nil {
		return err
	}
	restored := false
	defer func() {
		if !restored {
			_ = s.freeze()
		}
	}()
	enc := json.NewEncoder(out)
	if enc.Encode(s.status("blocked")) != nil {
		return errFlow
	}
	for input.Scan() {
		cmd := input.Text()
		switch cmd {
		case "round":
			if s.hold {
				cmd = "wan_busy"
			} else if err = s.sample(); err != nil {
				return err
			}
		case "hold", "resume", "vpn", "proxy", "auto":
			if s.hold && cmd != "resume" || !s.hold && cmd == "resume" {
				cmd = "conflict"
				break
			}
			if err = s.freeze(); err != nil {
				return err
			}
			if cmd == "hold" || cmd == "resume" {
				s.hold = cmd == "hold"
			} else {
				s.manual = map[string]string{"vpn": plan.Backup, "proxy": plan.Health.Snapshot.Pair.Proxy.Profile}[cmd]
			}
			if err = s.reset(); err != nil {
				return err
			}
		case "restore":
			if s.hold || s.manual != plan.Health.Snapshot.Pair.Proxy.Profile {
				cmd = "not_confirmed"
				break
			}
			if err = s.sample(); err != nil {
				return err
			}
			if err = s.restore(); err != nil {
				return err
			}
			restored = true
			return enc.Encode(s.status("restored"))
		case "status":
			if err = s.readback(); err != nil {
				return err
			}
		default:
			cmd = "denied"
		}
		if enc.Encode(s.status(cmd)) != nil {
			return errFlow
		}
	}
	if input.Err() != nil {
		return errFlow
	}
	return nil
}
