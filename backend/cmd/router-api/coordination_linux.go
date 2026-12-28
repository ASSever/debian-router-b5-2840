package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/configplan"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/coordgate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

var (
	errCoordBusy     = errors.New("configuration busy or revision changed")
	errCoordRecovery = errors.New("configuration recovery required")
	errCoordInput    = errors.New("expected inspect, prepare ID REVISION, status ID or cancel ID")
	errCoordSpace    = errors.New("insufficient preparation space")
	errCoordSnapshot = errors.New("preparation failed, check the operation ID")
)

// The diagnostic is local only. It accepts neither paths, documents nor
// adapter names. It cannot change a production generation.
type rehearsal struct {
	state, dir, active string
	withOwners         func(bool, func(*network.NetworkTransaction) error) error
	free               func(string) bool
	checkpoint         func(string) error
}

type coordRequest struct{ action, id, revision string }
type coordReply struct {
	Stage    string   `json:"stage"`
	ID       string   `json:"id,omitempty"`
	Revision string   `json:"revision"`
	Prefix   string   `json:"id_prefix,omitempty"`
	Owners   []string `json:"owners,omitempty"`
}

func parseRehearsal(args []string) (coordRequest, error) {
	switch {
	case len(args) == 1 && args[0] == "inspect":
		return coordRequest{action: "inspect"}, nil
	case len(args) == 2 && (args[0] == "cancel" || args[0] == "status") && privilegedagent.ValidRestoreID(args[1]):
		return coordRequest{action: args[0], id: args[1]}, nil
	case len(args) == 3 && args[0] == "prepare" && privilegedagent.ValidRestoreID(args[1]) && validRevision(args[2]):
		return coordRequest{args[0], args[1], args[2]}, nil
	}
	return coordRequest{}, errCoordInput
}

func validRevision(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

func runRehearsal(args []string, out io.Writer) error {
	req, err := parseRehearsal(args)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("configuration rehearsal requires root")
	}
	c := rehearsal{
		state: factoryState, dir: "/var/lib/debian-router-coordinator",
		active: coordgate.Pending, free: roomForRehearsal,
		withOwners: rehearsalOwners, checkpoint: func(string) error { return nil },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reply, err := c.run(ctx, req)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(reply)
}

// The API directory is already locked. Never re-enter the agent over its
// socket or reacquire the installer/network locks from inside this call.
func rehearsalOwners(write bool, fn func(*network.NetworkTransaction) error) error {
	m, err := network.NewStaticWANManager()
	if err != nil {
		return errCoordBusy
	}
	locked := m.WithProjection
	if write {
		locked = m.WithSystemMaintenance
	}
	var result error
	err = locked(func() error {
		for _, p := range []string{"/var/lib/debian-router-upgrade/pending", "/var/lib/debian-router-agent/restore-journal.json"} {
			if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
				return errCoordBusy
			}
		}
		status, err := m.TransactionStatus()
		if err != nil {
			return errCoordBusy
		}
		return proxy.WithPreparationRead(func() error {
			result = fn(status.Transaction)
			return result
		})
	})
	if result != nil {
		return result
	}
	if err != nil {
		return errCoordBusy
	}
	return nil
}

// These synthetic objects exercise the real comparison and dependency
// graph. A new production adapter cannot be selected by changing the CLI.
func rehearsalGraph() (configplan.Comparison, []string, error) {
	before := portable.Document{Schema: portable.Schema, Format: portable.Format, Sections: portable.Sections{
		WAN:     &portable.WAN{Port: "wan", Mode: "dhcp"},
		LAN:     &portable.LAN{Port: "lan", Uplink: "wan", Address: "192.0.2.1/24", PoolStart: "192.0.2.100", PoolEnd: "192.0.2.120"},
		Devices: &portable.Collection[portable.Device]{Mode: "merge", Items: []portable.Device{}},
	}}
	after := before
	after.Sections.WAN = &portable.WAN{Port: "wan", Mode: "static", Static: &portable.Static{Address: "198.51.100.2/24", Gateway: "198.51.100.1", DNS: []string{"198.51.100.1"}}}
	lan := *before.Sections.LAN
	lan.PoolEnd = "192.0.2.130"
	after.Sections.LAN = &lan
	after.Sections.Devices = &portable.Collection[portable.Device]{Mode: "merge", Items: []portable.Device{{ID: "test", Zone: "lan", MAC: "02:00:00:00:00:01", Name: "fixture", Offline: 15}}}
	if before.Validate() != nil || after.Validate() != nil {
		return configplan.Comparison{}, nil, errCoordInput
	}
	diff, err := configplan.Compare(before, after)
	if err != nil {
		return diff, nil, errCoordInput
	}
	order, err := diff.PreparationOrder(map[string]bool{"ports": true, "provider": true})
	if err != nil || !slices.Equal(order, []string{"devices", "wan", "lan"}) {
		return diff, nil, errCoordInput
	}
	return diff, order, nil
}

func (c rehearsal) run(ctx context.Context, req coordRequest) (coordReply, error) {
	var reply coordReply
	unlock, err := lockState(c.state, true)
	if err != nil {
		return reply, errCoordBusy
	}
	defer unlock()
	plan, owners, err := rehearsalGraph()
	if err != nil {
		return reply, err
	}
	log, pending, err := c.readLog(owners)
	if err != nil {
		return reply, errCoordRecovery
	}
	if pending != nil && (req.action == "inspect" || pending.ID == req.id) {
		if req.action == "prepare" && req.revision != pending.Revision {
			return reply, errCoordBusy
		}
		if req.action == "cancel" {
			return c.cancel(log, pending)
		}
		if pending.Stage == "prepared" && c.verify(ctx, pending) != nil {
			return reply, errCoordRecovery
		}
		return pending.reply(), nil
	}
	for _, prior := range log.Closed {
		if prior.ID == req.id {
			if req.action == "prepare" && prior.Revision != req.revision {
				return reply, errCoordBusy
			}
			return coordReply{ID: req.id, Stage: "cancelled", Revision: prior.Revision}, nil
		}
	}
	if pending != nil {
		return reply, errCoordBusy
	}
	if req.action != "inspect" && req.action != "prepare" {
		return reply, errors.New("unknown preparation ID")
	}
	if _, err := os.Lstat(filepath.Join(c.state, restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
		return reply, errCoordBusy
	}
	err = c.withOwners(req.action == "prepare", func(j *network.NetworkTransaction) error {
		prefix := fmt.Sprintf("%016x", log.Next)
		revision := digestJSON(struct {
			Domain string
			Base   *network.NetworkTransaction
			Plan   configplan.Comparison
			Prefix string
		}{"rehearsal-v1", j, plan, prefix})
		if req.action == "inspect" {
			reply = coordReply{Stage: "idle", Prefix: prefix, Revision: revision, Owners: owners}
			return nil
		}
		if len(req.id) != 32 || req.revision != revision || req.id[:16] != prefix {
			return errCoordBusy
		}
		if !c.free(filepath.Dir(c.active)) {
			return errCoordSpace
		}
		if err := c.initStore(); err != nil {
			return errCoordRecovery
		}
		if !c.free(c.dir) {
			return errCoordSpace
		}
		undo := slices.Clone(owners)
		slices.Reverse(undo)
		journal := &coordJournal{Version: 1, ID: req.id, Revision: revision, Stage: "preparing", Order: owners, Undo: undo}
		if err := c.checkpoint("before"); err != nil {
			return errCoordSnapshot
		}
		if err := saveCoord(c.active, journal); err != nil {
			return errCoordRecovery
		}
		if err := c.capture(ctx, journal); err != nil {
			if _, e := c.cancel(log, journal); e != nil {
				return errCoordRecovery
			}
			return errCoordSnapshot
		}
		journal.Stage = "prepared"
		if err := saveCoord(c.active, journal); err != nil {
			return errCoordRecovery
		}
		if err := c.checkpoint("prepared"); err != nil {
			return errCoordRecovery
		}
		reply = journal.reply()
		return nil
	})
	return reply, err
}
