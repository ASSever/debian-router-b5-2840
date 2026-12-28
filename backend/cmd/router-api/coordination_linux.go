package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	errCoordRecovery = errors.New("configuration recovery required: keep the journal, see docs/network-rollback.md")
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
	trial              *trialSystem
	foundation         bool
	services           bool
	file               bool
}

type coordRequest struct{ action, id, revision string }
type coordReply struct {
	Stage      string   `json:"stage"`
	ID         string   `json:"id,omitempty"`
	Revision   string   `json:"revision"`
	Prefix     string   `json:"id_prefix,omitempty"`
	Owners     []string `json:"owners,omitempty"`
	DeadlineUS int64    `json:"deadline_us,omitempty"`
	Fixture    *bool    `json:"fixture,omitempty"`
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
	if len(args) == 1 && args[0] == "file-worker" {
		return runFileWorker(os.Stdin, out)
	}
	if len(args) > 0 && args[0] == "services" {
		return runServices(args[1:], os.Stdin, out)
	}
	if len(args) > 0 && args[0] == "foundation" {
		return runFoundation(foundationCoordinator(), args[1:], os.Stdin, out)
	}
	if len(args) == 3 && args[0] == "file" && (args[1] == "status" || args[1] == "cancel" || args[1] == "recover") {
		return runFoundation(fileCoordinator(), args[1:], os.Stdin, out)
	}
	trial := len(args) > 0 && args[0] == "trial"
	if trial {
		args = args[1:]
	}
	req, err := parseRehearsal(args)
	if !trial && len(args) == 1 && args[0] == "startup" {
		req, err = coordRequest{action: "startup"}, nil
	}
	if trial && len(args) == 2 && privilegedagent.ValidRestoreID(args[1]) {
		switch args[0] {
		case "arm", "confirm", "recover":
			req, err = coordRequest{action: args[0], id: args[1]}, nil
		}
	}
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
	if trial {
		c.dir = "/var/lib/debian-router-trial"
		c.trial = newTrialSystem()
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
	return withConfigurationOwners(write, false, fn)
}
func withConfigurationOwners(write, services bool, fn func(*network.NetworkTransaction) error) error {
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
		hold := proxy.WithPreparationRead
		if services && write {
			hold = proxy.WithGenerationWrite
		}
		return hold(func() error {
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
	unlock, err := lockStateMode(c.state, true, req.action != "startup")
	if err != nil {
		return reply, errCoordBusy
	}
	defer unlock()
	// The boot check is also installed on the agent startup path. It
	// covers a crash before the ID-specific service was registered.
	if req.action == "startup" {
		var initial coordJournal
		if err := readCoord(c.active, &initial); errors.Is(err, os.ErrNotExist) {
			return coordReply{Stage: "idle"}, nil
		} else if err != nil || !bootPattern.MatchString(initial.OriginBoot) {
			return reply, errCoordRecovery
		}
		if initial.Services {
			_, err := serviceCoordinator().servicesLocked(ctx, req, serviceInput{})
			return coordReply{Stage: "startup"}, err
		}
		if initial.File != nil {
			return coordReply{Stage: "startup"}, fileCoordinator().startupFoundation(ctx)
		}
		if initial.Foundation {
			return coordReply{Stage: "startup"}, foundationCoordinator().startupFoundation(ctx)
		}
		if initial.Original != nil {
			c.dir = "/var/lib/debian-router-trial"
			c.trial = newTrialSystem()
		}
	}
	plan, owners, err := rehearsalGraph()
	if err != nil {
		return reply, err
	}
	log, pending, err := c.readLog(owners)
	if err != nil {
		return reply, errCoordRecovery
	}
	if req.action == "startup" {
		if pending == nil {
			return reply, errCoordRecovery
		}
		boot, err := network.CurrentRestoreBoot()
		if err != nil || !bootPattern.MatchString(boot) {
			return reply, errCoordRecovery
		}
		if pending.Window != nil {
			if pending.OriginBoot == boot && !pending.closed() && c.trial.remaining(pending.Window) > 0 {
				return pending.reply(), nil
			}
			return c.runTrial(ctx, log, pending, "recover")
		}
		if pending.OriginBoot != boot || pending.Stage == "cancelling" {
			return c.cancel(log, pending)
		}
		return pending.reply(), nil
	}
	if pending != nil && (req.action == "inspect" || pending.ID == req.id) {
		if req.action == "prepare" && req.revision != pending.Revision {
			return reply, errCoordBusy
		}
		if pending.Window != nil || req.action == "arm" || req.action == "confirm" || req.action == "recover" {
			return c.runTrial(ctx, log, pending, req.action)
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
			return prior.reply(), nil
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
		prefix := c.prefix(log.Next)
		var value *bool
		if c.trial != nil {
			current, err := c.fixture()
			if err != nil {
				return errCoordRecovery
			}
			value = &current
		}
		revision := digestJSON(struct {
			Domain  string
			Base    *network.NetworkTransaction
			Plan    configplan.Comparison
			Prefix  string
			Fixture *bool `json:",omitempty"`
		}{"rehearsal-v1", j, plan, prefix, value})
		if req.action == "inspect" {
			reply = coordReply{Stage: "idle", Prefix: prefix, Revision: revision, Owners: owners, Fixture: value}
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
		boot, err := network.CurrentRestoreBoot()
		if err != nil || !bootPattern.MatchString(boot) {
			return errCoordRecovery
		}
		journal := &coordJournal{Version: 1, ID: req.id, Revision: revision, Stage: "preparing", Order: owners, Undo: undo, Original: value, OriginBoot: boot}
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
