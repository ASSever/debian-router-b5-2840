package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/coordgate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

func serviceCoordinator() rehearsal {
	return rehearsal{state: factoryState, dir: "/var/lib/debian-router-services", active: coordgate.Pending,
		free: roomForRehearsal, withOwners: func(write bool, fn func(*network.NetworkTransaction) error) error {
			return withConfigurationOwners(write, true, fn)
		},
		checkpoint: func(string) error { return nil }, services: true, trial: newTrialSystem()}
}

func runServices(args []string, in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("service transaction requires root")
	}
	var req coordRequest
	var patch serviceInput
	switch {
	case len(args) == 1 && (args[0] == "inspect" || args[0] == "preview"):
		req.action = args[0]
	case len(args) == 3 && args[0] == "apply" && privilegedagent.ValidRestoreID(args[1]) && validRevision(args[2]):
		req = coordRequest{args[0], args[1], args[2]}
	case len(args) == 2 && privilegedagent.ValidRestoreID(args[1]) && slices.Contains([]string{"status", "confirm", "cancel", "recover"}, args[0]):
		req = coordRequest{action: args[0], id: args[1]}
	default:
		return errCoordInput
	}
	if req.action == "preview" || req.action == "apply" {
		raw, err := io.ReadAll(io.LimitReader(in, 65537))
		if err != nil || len(raw) > 65536 || strictServiceJSON(raw, &patch) != nil {
			return errServicePlan
		}
	}
	c := serviceCoordinator()
	unlock, err := lockStateMode(c.state, true, true)
	if err != nil {
		return errCoordBusy
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	reply, err := c.servicesLocked(ctx, req, patch)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(reply)
}

func (c rehearsal) servicesLocked(ctx context.Context, req coordRequest, in serviceInput) (coordReply, error) {
	var reply coordReply
	log, j, err := c.readLog([]string{"services"})
	if err != nil {
		return reply, errCoordRecovery
	}
	if j != nil {
		if req.id != j.ID && req.action != "inspect" && req.action != "startup" || req.action == "apply" && req.revision != j.Revision {
			return reply, errCoordBusy
		}
		switch req.action {
		case "status", "inspect", "apply":
			if req.action == "apply" && j.RequestDigest != digestJSON(in) {
				return reply, errCoordBusy
			}
			return j.reply(), nil
		case "startup":
			boot, _, e := c.trial.now()
			if e != nil {
				return reply, errCoordRecovery
			}
			if boot == j.OriginBoot && j.Stage == "waiting" && c.trial.remaining(j.Window) > 0 {
				return j.reply(), nil
			}
			req.action = "recover"
		}
		m, err := network.NewStaticWANManager()
		if err != nil {
			return reply, errCoordRecovery
		}
		var decision error
		err = m.WithFoundationRecovery(func() error {
			return proxy.WithGenerationWrite(func() error {
				reply, decision = c.decideServices(ctx, log, j, req.action)
				return decision
			})
		})
		if err != nil && decision == nil {
			return reply, errCoordBusy
		}
		return reply, decision
	}
	for _, r := range log.Closed {
		if r.ID == req.id {
			if req.action == "apply" && (r.Revision != req.revision || r.RequestDigest != digestJSON(in)) {
				return reply, errCoordBusy
			}
			return r.reply(), nil
		}
	}
	if req.action != "inspect" && req.action != "preview" && req.action != "apply" {
		return reply, errCoordInput
	}
	if _, err = os.Lstat(filepath.Join(c.state, restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
		return reply, errCoordBusy
	}
	err = c.withOwners(req.action == "apply", func(_ *network.NetworkTransaction) error {
		prefix := c.prefix(log.Next)
		reply = coordReply{Stage: "idle", Prefix: prefix}
		if req.action == "inspect" {
			return nil
		}
		s, e := planServices(ctx, in, prefix)
		if e != nil || !s.valid(prefix) || s.verify(ctx, false) != nil {
			return errServicePlan
		}
		revision := s.revision()
		if req.action == "preview" {
			reply.Stage = "prepared-preview"
			reply.Revision = revision
			reply.Owners = s.owners()
			return nil
		}
		if req.revision != revision || req.id[:16] != prefix {
			return errCoordBusy
		}
		reply, e = c.beginServices(ctx, log, req, s, digestJSON(in))
		return e
	})
	return reply, err
}

func (c rehearsal) readServices(j *coordJournal) (serviceImage, error) {
	var s serviceImage
	dir, err := os.Lstat(c.work())
	if err != nil || !coordOwned(dir, true) {
		return s, errCoordRecovery
	}
	raw, err := readCoordBytes(filepath.Join(c.work(), "services"), maxCoordImage)
	if err != nil || len(j.Hashes) != 1 || digestJSON(raw) != j.Hashes[0] || json.Unmarshal(raw, &s) != nil || !s.valid(j.ID[:16]) || s.revision() != j.Revision {
		return s, errCoordRecovery
	}
	return s, nil
}

func (c rehearsal) beginServices(ctx context.Context, log coordLog, req coordRequest, s serviceImage, request string) (coordReply, error) {
	var empty coordReply
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > maxCoordImage || !c.free(filepath.Dir(c.active)) || c.initStore() != nil || !c.free(c.dir) {
		return empty, errCoordSpace
	}
	boot, _, err := c.trial.now()
	if err != nil || c.trial.available(req.id) != nil {
		return empty, errCoordRecovery
	}
	j := &coordJournal{Version: 1, ID: req.id, Revision: req.revision, RequestDigest: request, Order: []string{"services"}, Undo: []string{"services"}, OriginBoot: boot, Services: true}
	if c.persistStage(j, "preparing") != nil {
		return empty, errCoordRecovery
	}
	if os.Mkdir(c.work(), 0700) != nil || syncCoordDir(c.dir) != nil || writeCoordImage(filepath.Join(c.work(), "services"), raw) != nil || syncCoordDir(c.work()) != nil {
		if _, e := c.cancel(log, j); e != nil {
			return empty, errCoordRecovery
		}
		return empty, errCoordSnapshot
	}
	j.Hashes = []string{digestJSON(raw)}
	if _, err = c.readServices(j); err != nil || c.persistStage(j, "prepared") != nil {
		return empty, errCoordRecovery
	}
	boot, now, err := c.trial.now()
	if err != nil || boot != j.OriginBoot {
		return empty, errCoordRecovery
	}
	j.Window = &trialWindow{boot, now, now + foundationDurationUS}
	if c.persistStage(j, "arming") != nil {
		return empty, errCoordRecovery
	}
	if c.trial.arm(*j) != nil || c.trial.ready(*j) != nil || s.verify(ctx, false) != nil || c.trial.remaining(j.Window) < 60_000_000 {
		if _, e := c.decideServices(ctx, log, j, "cancel"); e != nil {
			return empty, errCoordRecovery
		}
		return empty, errCoordBusy
	}
	if c.persistStage(j, "applying") != nil {
		return empty, errCoordRecovery
	}
	if s.move(ctx, false, c.checkpoint) != nil || s.verify(ctx, true) != nil || c.trial.ready(*j) != nil || c.trial.remaining(j.Window) == 0 {
		recovery, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		if _, e := c.decideServices(recovery, log, j, "cancel"); e != nil {
			return empty, errCoordRecovery
		}
		return empty, errors.New("service change failed and was rolled back")
	}
	if c.persistStage(j, "waiting") != nil {
		return empty, errCoordRecovery
	}
	return j.reply(), nil
}

func (c rehearsal) decideServices(ctx context.Context, log coordLog, j *coordJournal, action string) (coordReply, error) {
	var empty coordReply
	if j.closed() {
		return c.finish(log, j)
	}
	if j.Window == nil {
		if action == "confirm" {
			return empty, errCoordBusy
		}
		return c.cancel(log, j)
	}
	if action == "recover" && j.Stage == "waiting" && c.trial.remaining(j.Window) > 0 {
		return j.reply(), nil
	}
	if j.Stage != "arming" {
		s, err := c.readServices(j)
		if err != nil {
			return empty, err
		}
		if action == "confirm" && j.Stage == "waiting" && s.verify(ctx, true) == nil && c.trial.ready(*j) == nil && c.trial.remaining(j.Window) > 0 {
			if c.persistStage(j, "confirmed") != nil {
				return empty, errCoordRecovery
			}
			return c.finish(log, j)
		}
		if c.persistStage(j, "reverting") != nil || s.move(ctx, true, c.checkpoint) != nil {
			return empty, errCoordRecovery
		}
	}
	if c.persistStage(j, "rolled-back") != nil {
		return empty, errCoordRecovery
	}
	return c.finish(log, j)
}
