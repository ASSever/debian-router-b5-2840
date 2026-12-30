package network

import (
	"crypto/rand"
	"errors"
	"maps"
	"strings"
	"sync"
	"time"
)

// Permanent state and temporary ownership never share a collection. The
// laboratory has one WAN. Both protocol and WAN are part of the resource.
const (
	igdAdd          = "AddPortMapping"
	igdDelete       = "DeletePortMapping"
	igdWAN          = "wan0"
	igdDeviceLimit  = 2
	igdSegmentLimit = 8
	igdMinSeconds   = 30
	igdMaxSeconds   = 600
)

var errIGDPolicy = errors.New("invalid isolated IGD policy")

type igdRequest struct {
	Action, Source, Protocol, Target string
	External, Internal               uint16
	Seconds                          uint32
}

type igdKey struct {
	WAN, Protocol string
	External      uint16
}

type igdGrant struct {
	igdKey
	ID                    string
	Mark                  uint32 `json:"-"`
	Source, Owner, Target string
	Internal              uint16
	Issued, Expires       time.Time
}

type igdGrants map[igdKey]igdGrant

type igdPolicy struct {
	Devices  map[string]string `json:"devices"`
	Forwards []PortForward     `json:"forwards"`
}

type igdRegistry struct {
	mu       sync.Mutex
	allocate func() (uint32, error)
	owners   map[string]string
	// Presence reserves a port even if the manual rule is disabled. The
	// value distinguishes that reservation from an active manual forward.
	manual  map[igdKey]bool
	grants  igdGrants
	binding func(source, mac string, until time.Time) bool
	commit  func(igdGrants) error
	now     func() time.Time
}

func newIGDRegistry(p igdPolicy, binding func(string, string, time.Time) bool, allocate func() (uint32, error), commit func(igdGrants) error) (*igdRegistry, error) {
	allowed := map[string]string{igdClient: "02:00:00:00:00:10", "192.0.2.11": "02:00:00:00:00:11"}
	if len(p.Devices) == 0 || p.Forwards == nil || allocate == nil || binding == nil || commit == nil {
		return nil, errIGDPolicy
	}
	for ip, mac := range p.Devices {
		if mac == "" || allowed[ip] != mac {
			return nil, errIGDPolicy
		}
	}
	forwards, err := normalizeForwards(p.Forwards)
	if err != nil {
		return nil, err
	}
	r := &igdRegistry{
		allocate: allocate, owners: maps.Clone(p.Devices), manual: make(map[igdKey]bool),
		grants: make(igdGrants), binding: binding, commit: commit, now: time.Now,
	}
	for _, f := range forwards {
		for _, proto := range strings.Split(f.Protocol, "+") {
			for offset := range f.width() {
				r.manual[igdKey{igdWAN, strings.ToUpper(proto), f.WANPort + uint16(offset)}] = f.active()
			}
		}
	}
	return r, nil
}

func igdPort(p uint16) bool { return p >= 40000 && p <= 40009 }

func (r *igdRegistry) apply(q igdRequest) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if q.Protocol != "TCP" && q.Protocol != "UDP" || !igdPort(q.External) {
		return 402
	}
	switch q.Action {
	case igdAdd:
		if !igdPort(q.Internal) || q.Seconds < igdMinSeconds || q.Seconds > igdMaxSeconds {
			return 402
		}
		if q.Source != q.Target {
			return 606
		}
	case igdDelete:
		if q.Target != "" || q.Internal != 0 || q.Seconds != 0 {
			return 402
		}
	default:
		return 401
	}
	owner := r.owners[q.Source]
	now := r.now()
	until := now.Add(time.Duration(q.Seconds) * time.Second)
	if owner == "" || !r.binding(q.Source, owner, until) {
		return 606
	}
	key := igdKey{igdWAN, q.Protocol, q.External}
	if active, reserved := r.manual[key]; reserved {
		if q.Action == igdDelete || !active {
			return 606
		}
		return 718
	}
	next := maps.Clone(r.grants)
	maps.DeleteFunc(next, func(_ igdKey, g igdGrant) bool { return !now.Before(g.Expires) })
	old, exists := next[key]
	if exists && (old.Source != q.Source || old.Owner != owner) {
		if q.Action == igdDelete {
			return 606
		}
		return 718
	}
	if q.Action == igdDelete {
		if !exists {
			return 714
		}
		delete(next, key)
	} else {
		if exists && (old.Internal != q.Internal || old.Target != q.Target) {
			return 718
		}
		count := 0
		for _, g := range next {
			if g.Owner == owner {
				count++
			}
		}
		if !exists && (count >= igdDeviceLimit || len(next) >= igdSegmentLimit) {
			return 501
		}
		// A renewal retains its conntrack identity. Reuse of the same
		// port after expiry or revocation must not authorize old sessions.
		id, mark := old.ID, old.Mark
		if !exists {
			id = rand.Text()
			var err error
			mark, err = r.allocate()
			if err != nil {
				return 501
			}
		}
		next[key] = igdGrant{ID: id, Mark: mark, igdKey: key, Source: q.Source, Owner: owner, Target: q.Target, Internal: q.Internal, Issued: now, Expires: until}
	}
	if r.commit(next) != nil {
		return 501
	}
	r.grants = next
	return 0
}
