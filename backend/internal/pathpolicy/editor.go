package pathpolicy

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
)

// EditorPolicy belongs to one opt-in forwarding scope. It cannot change
// the observer, the permitted destinations, or the capabilities of an exit.
type EditorPolicy struct {
	Groups  []SourceGroup `json:"groups"`
	Aliases []string      `json:"aliases"`
	Rules   []EditorRule  `json:"rules"`
}
type EditorRule struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	Profile     string `json:"profile"`
}
type EditRequest struct {
	Focus    string        `json:"focus,omitempty"`
	Mode     string        `json:"mode"`
	Revision string        `json:"revision,omitempty"`
	Policy   *EditorPolicy `json:"policy,omitempty"`
	Receipt  string        `json:"receipt,omitempty"`
	Confirm  bool          `json:"confirm,omitempty"`
	Shared   bool          `json:"shared,omitempty"`
}
type EditFlow struct {
	Packet  Packet      `json:"packet"`
	Rule    string      `json:"rule,omitempty"`
	Reason  string      `json:"reason"`
	Path    Kind        `json:"path"`
	Source  string      `json:"source"`
	Domain  *DomainView `json:"domain,omitempty"`
	Matches []string    `json:"matches"`
	Until   int64       `json:"until"`
}
type EditorState struct {
	Revision     string       `json:"revision"`
	Generation   uint32       `json:"generation"`
	Policy       EditorPolicy `json:"policy"`
	Devices      []string     `json:"devices"`
	Destinations []string     `json:"destinations"`
	Forecast     []EditFlow   `json:"forecast"`
	Shared       bool         `json:"shared"`
	Receipt      string       `json:"receipt,omitempty"`
	Expires      int64        `json:"expires,omitempty"`
	At           int64        `json:"at"`
	Deadline     int64        `json:"deadline"`
	Allowed      uint64       `json:"allowed"`
	Denied       uint64       `json:"denied"`
}

var (
	ErrEditConflict = errors.New("editor_revision")
	ErrEditInvalid  = errors.New("editor_invalid")
	ErrEditExpired  = errors.New("editor_expired")
	ErrEditOffline  = errors.New("editor_offline")
)

func DecodeEdit(in io.Reader, apply bool) (EditRequest, error) {
	const maxSize = 32768
	var r EditRequest
	buf, err := io.ReadAll(io.LimitReader(in, maxSize+1))
	if err != nil || len(buf) > maxSize || json.Unmarshal(buf, &r) != nil {
		return r, ErrEditInvalid
	}
	encoded, err := json.Marshal(r)
	a, b := jsontext.Value(buf), jsontext.Value(encoded)
	if err != nil || a.Canonicalize() != nil || b.Canonicalize() != nil || !bytes.Equal(a, b) {
		return r, ErrEditInvalid
	}
	switch {
	case !apply && r == (EditRequest{Mode: "read"}):
	case r.Policy == nil || len(r.Revision) != 32:
		return r, ErrEditInvalid
	case !apply && r.Mode == "review" && r.Receipt == "" && !r.Confirm && !r.Shared:
	case apply && r.Mode == "apply" && len(r.Receipt) == 32 && r.Confirm:
	default:
		return r, ErrEditInvalid
	}
	return r, nil
}

type editor struct {
	base        Snapshot
	state       EditorState
	tickets     map[string]editTicket
	lastID      string
	lastRequest [32]byte
}
type editTicket struct {
	hash    [32]byte
	expires int64
}

func nonce() string {
	var n [16]byte
	rand.Read(n[:])
	return hex.EncodeToString(n[:])
}
func digest(v any) [32]byte { data, _ := json.Marshal(v); return sha256.Sum256(data) }

// A trusted observer supplies one immutable generation. No grant outlives
// the observations and reconnecting a different observer invalidates every draft.
func openEditor(s Snapshot, now int64) (*editor, error) {
	m, d := s.Sources, s.DNS
	if m == nil || d == nil || !m.Complete || m.At > now || now-m.At > 5 || !s.Forwarding ||
		!d.Complete || d.Mode != "managed" || s.Packet.Zone != "lan" || len(s.Guards)+len(s.Occupied)+len(s.Rules)+len(m.Groups) != 0 ||
		s.Pair != nil || len(m.Observations) == 0 || len(m.Observations) > 8 || len(d.Targets) == 0 || len(d.Targets) > 8 ||
		len(s.Profiles) != 2 || s.Profiles[0] != (Profile{ID: "direct", Kind: Direct, Ready: true, IPv6: true}) ||
		s.Profiles[1] != (Profile{ID: "block", Kind: Block, Ready: true, IPv6: true}) || !s.Decide().Valid {
		return nil, ErrEditInvalid
	}
	m.At = now
	live, _ := m.current()
	st := EditorState{Policy: EditorPolicy{[]SourceGroup{}, []string{}, []EditorRule{}}, Revision: nonce(), Destinations: slices.Clone(d.Targets)}
	for _, o := range m.Observations {
		if live[o.IP].Key != o.Key {
			return nil, ErrEditInvalid
		}
		if !slices.Contains(st.Devices, o.Key) {
			st.Devices = append(st.Devices, o.Key)
		}
	}
	for _, r := range d.Replies {
		name := canonicalDomain(r.Name)
		if !slices.Contains(st.Devices, r.Key) || name == "" {
			return nil, ErrEditInvalid
		}
		if !slices.Contains(st.Destinations, name) {
			st.Destinations = append(st.Destinations, name)
		}
	}
	return &editor{base: s, state: st, tickets: map[string]editTicket{}}, nil
}

func (e *editor) project(p EditorPolicy, now int64) ([]EditFlow, error) {
	s := e.base
	m := *s.Sources
	m.At, m.Groups = now, p.Groups
	s.Sources = &m
	if p.Aliases == nil || p.Rules == nil || len(p.Aliases) > 8 || len(p.Groups) > 8 || len(p.Rules) > 24 {
		return nil, ErrEditInvalid
	}
	for _, g := range p.Groups {
		if len(g.Members) == 0 {
			return nil, ErrEditInvalid
		}
		for _, key := range g.Members {
			if !slices.Contains(e.state.Devices, key) {
				return nil, ErrEditInvalid
			}
		}
	}
	s.Profiles = slices.Clone(s.Profiles)
	for _, alias := range p.Aliases {
		s.Profiles = append(s.Profiles, Profile{ID: alias, Kind: "alias", Ref: "direct"})
	}
	s.Rules = make([]Rule, 0, len(p.Rules))
	for i, r := range p.Rules {
		key, isDevice := strings.CutPrefix(r.Source, "device:")
		if !selector(r.Source) || isDevice && !slices.Contains(e.state.Devices, key) ||
			r.Destination != "*" && !slices.Contains(e.state.Destinations, r.Destination) {
			return nil, ErrEditInvalid
		}
		s.Rules = append(s.Rules, Rule{ID: r.ID, Zone: "lan", Priority: uint16(i + 1), Source: r.Source,
			Destination: r.Destination, Protocol: r.Protocol, Profile: r.Profile})
	}
	targets, reason := s.validate()
	if reason != "" {
		return nil, ErrEditInvalid
	}
	index, reason := s.indexDNS()
	if reason != "" {
		return nil, ErrEditInvalid
	}
	var flows []EditFlow
	for _, o := range m.Observations {
		_, mac, _ := strings.Cut(o.Key, "/")
		for _, dst := range s.DNS.Targets {
			if strings.Contains(o.IP, ":") != strings.Contains(dst, ":") {
				continue
			}
			for _, proto := range []string{"tcp", "udp"} {
				s.Packet = Packet{Zone: "lan", Source: o.IP, MAC: mac, Destination: dst, Protocol: proto, Port: s.Packet.Port}
				d := s.decide(targets, index)
				f := EditFlow{s.Packet, d.Rule, d.Reason, d.Path, o.Key, d.Domain, d.Source.Matches, 0}
				if d.Source.Binding != nil {
					f.Until = d.Source.Binding.Until
					if d.Domain != nil {
						f.Until = min(f.Until, d.Domain.Until)
					}
				}
				flows = append(flows, f)
			}
		}
	}
	if len(flows) == 0 {
		return nil, ErrEditInvalid
	}
	return flows, nil
}

func (e *editor) execute(r EditRequest, now int64, commit func(string) error) (EditorState, error) {
	st := e.state
	st.At = now
	if r.Mode == "apply" && r.Receipt != "" && r.Receipt == e.lastID && digest(r) == e.lastRequest {
		r = EditRequest{Mode: "read"}
	}
	p := st.Policy
	if r.Mode != "read" {
		if r.Revision != st.Revision {
			return st, ErrEditConflict
		}
		p = *r.Policy
	}
	flows, err := e.project(p, now)
	if err != nil {
		return st, err
	}
	st.Forecast = flows
	if r.Mode == "read" {
		return st, nil
	}
	st.Shared = len(p.Groups)+len(st.Policy.Groups) > 0 && !reflect.DeepEqual(st.Policy, p)
	expires := now + 30
	// Only positive admissions constrain the receipt. An unknown binding
	// stays closed. If the set of permitted tuples changes, review again.
	var grants []Packet
	// A card may be editing a block-only policy with no grants. Bind the
	// receipt to the selected source and its confirmed addresses as well.
	var addresses []string
	for _, f := range flows {
		if r.Focus != "" && f.Source == r.Focus && f.Until > now && !slices.Contains(addresses, f.Packet.Source) {
			addresses = append(addresses, f.Packet.Source)
		}
		if f.Path == Direct {
			expires = min(expires, f.Until-2)
			grants = append(grants, f.Packet)
		}
	}
	if r.Focus != "" && len(addresses) == 0 {
		return st, ErrEditConflict
	}
	hash := digest(struct {
		Focus     string
		Addresses []string
		Policy    EditorPolicy
		Grants    []Packet
	}{r.Focus, addresses, p, grants})
	if r.Mode == "review" {
		if expires > now && !reflect.DeepEqual(st.Policy, p) {
			for k, v := range e.tickets {
				if now >= v.expires {
					delete(e.tickets, k)
				}
			}
			if len(e.tickets) >= 32 {
				return st, ErrEditConflict
			}
			st.Receipt, st.Expires = nonce(), expires
			e.tickets[st.Receipt] = editTicket{hash, expires}
		}
		return st, nil
	}
	t, ok := e.tickets[r.Receipt]
	if !ok || hash != t.hash || !r.Confirm || st.Shared && !r.Shared {
		return st, ErrEditConflict
	}
	if now >= t.expires || now >= expires {
		return st, ErrEditExpired
	}
	if st.Generation >= 10000 {
		return st, ErrEditConflict
	}
	batch := e.batch(st.Generation, flows, now)
	if err := commit(batch); err != nil {
		return st, ErrEditOffline
	}
	e.state.Deadline = 0
	for _, f := range flows {
		if f.Path == Direct && (e.state.Deadline == 0 || e.state.Deadline > f.Until-2) {
			e.state.Deadline = f.Until - 2
		}
	}
	st.Deadline = e.state.Deadline
	e.state.Policy = p
	e.state.Revision = nonce()
	e.state.Generation++
	clear(e.tickets)
	e.lastID, e.lastRequest = r.Receipt, digest(r)
	st.Policy, st.Revision, st.Generation = p, e.state.Revision, e.state.Generation
	return st, nil
}

func (e *editor) batch(generation uint32, flows []EditFlow, now int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "delete element inet b5_editor generation { %d }\nadd element inet b5_editor generation { %d }\n", generation, generation+1)
	b.WriteString("flush set inet b5_editor allow4\nflush set inet b5_editor allow6\n")
	for _, f := range flows {
		if f.Path != Direct || f.Until-now <= 2 {
			continue
		}
		family := 4
		if strings.Contains(f.Packet.Source, ":") {
			family = 6
		}
		fmt.Fprintf(&b, "add element inet b5_editor allow%d { %s . %s . %s . %s . %d timeout %ds }\n",
			family, f.Packet.MAC, f.Packet.Source, f.Packet.Destination, f.Packet.Protocol, f.Packet.Port, f.Until-now-2)
	}
	return b.String()
}
