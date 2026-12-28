package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/netip"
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

const foundationDurationUS = int64(120 * time.Second / time.Microsecond)

type foundationInput struct {
	Ports           network.RoleBinding `json:"ports"`
	Candidate       json.RawMessage     `json:"candidate"`
	RemoveBridge    bool                `json:"remove_bridge,omitempty"`
	Linked          bool                `json:"apply_linked,omitempty"`
	ReplaceProfiles bool                `json:"replace_profiles,omitempty"`
}
type foundationProof struct {
	Gateway        string `json:"gateway"`
	TrustedHTTPS   bool   `json:"trusted_https"`
	ClientVerified bool   `json:"client_verified,omitempty"`
}
type foundationView struct {
	Stage   string          `json:"stage"`
	Prefix  string          `json:"id_prefix"`
	Request foundationInput `json:"request"`
}
type foundationPreview struct {
	Stage         string   `json:"stage"`
	Revision      string   `json:"revision"`
	Prefix        string   `json:"id_prefix"`
	Order         []string `json:"owners"`
	Gateway       string   `json:"gateway"`
	ReturnGateway string   `json:"return_gateway"`
	URL           string   `json:"panel"`
}
type foundationImage struct {
	Plan          network.Foundation
	Before, After string
	Services      *serviceImage  `json:",omitempty"`
	Clean         *cleanReadback `json:",omitempty"`
}

func foundationRead(in io.Reader, limit int64, value any) error {
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || int64(len(raw)) > limit || !jsontext.Value(raw).IsValid() {
		return errCoordInput
	}
	// encoding/json accepts case-insensitive struct keys by default. Allow
	// only exact envelope keys, including the independent port binding.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return errCoordInput
	}
	switch value.(type) {
	case *foundationInput:
		for key, raw := range fields {
			switch key {
			case "ports", "candidate":
			case "remove_bridge", "apply_linked", "replace_profiles":
				if bytes.Equal(raw, []byte("null")) {
					return errCoordInput
				}
			default:
				return errCoordInput
			}
		}
		if fields["ports"] == nil || fields["candidate"] == nil {
			return errCoordInput
		}
		var ids map[string]json.RawMessage
		if json.Unmarshal(fields["ports"], &ids) != nil || len(ids) != 4 {
			return errCoordInput
		}
		for _, k := range []string{"wan", "lan", "wan_device_id", "lan_device_id"} {
			if ids[k] == nil {
				return errCoordInput
			}
		}
	case *foundationProof:
		if (len(fields) != 2 && !(len(fields) == 3 && fields["client_verified"] != nil)) || fields["gateway"] == nil || fields["trusted_https"] == nil || bytes.Equal(fields["client_verified"], []byte("null")) {
			return errCoordInput
		}
	default:
		return errCoordInput
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		return errCoordInput
	}
	return nil
}

func foundationCoordinator() rehearsal {
	return rehearsal{state: factoryState, dir: "/var/lib/debian-router-foundation", active: coordgate.Pending, free: roomForRehearsal, withOwners: rehearsalOwners, checkpoint: func(string) error { return nil }, trial: newTrialSystem(), foundation: true}
}

// This executor accepts a network projection, never a path or a raw owner
// profile. Translate logical members only through the verified target map.
func foundationTarget(c network.ConfirmedNetwork, doc portable.Document, refs map[string]string, remove bool) (network.ConfirmedNetwork, error) {
	s := doc.Sections
	if s.WAN == nil || s.LAN == nil || s.Network == nil || s.WAN.Mode == "pppoe" {
		return c, errCoordInput
	}
	next, err := doc.LinkedOwners(c)
	if err != nil {
		return c, errCoordInput
	}
	next.Mode, next.Static = s.WAN.Mode, nil
	if w := s.WAN.Static; w != nil {
		next.Static = &network.StaticWANConfig{Address: w.Address, Gateway: w.Gateway, DNS: w.DNS}
	}
	next.LAN.Address, next.LAN.PoolStart, next.LAN.PoolEnd = s.LAN.Address, s.LAN.PoolStart, s.LAN.PoolEnd
	if remove != (c.LAN.Bridge != nil && s.Network.Bridge == nil) {
		return c, errCoordInput
	}
	next.LAN.Bridge = nil
	if src := s.Network.Bridge; src != nil {
		b := *src
		b.Members = slices.Clone(src.Members)
		for i, key := range src.Members {
			if refs[key] == "" {
				return c, network.ErrRoleDeviceChanged
			}
			b.Members[i] = refs[key]
		}
		if src.VLAN != nil {
			plan := *src.VLAN
			plan.Ports = slices.Clone(src.VLAN.Ports)
			for i, p := range plan.Ports {
				if refs[p.Name] == "" {
					return c, network.ErrRoleDeviceChanged
				}
				plan.Ports[i].Name = refs[p.Name]
			}
			b.VLAN = &plan
		}
		next.LAN.Bridge = &b
	}
	// Equality of the complete canonical document catches hidden removals,
	// extra sections, noncanonical identities and unsupported link modes.
	check, _, err := portable.Applied(next)
	if err != nil || digestJSON(check) != digestJSON(doc.Canonical()) {
		return c, errCoordInput
	}
	return next, nil
}

func foundationGateway(l network.LANConfig) string {
	return netip.MustParsePrefix(l.Address).Addr().String()
}

func (c rehearsal) planFoundation(ctx context.Context, m *network.StaticWANManager, req coordRequest, in foundationInput, log coordLog) (any, error) {
	current, err := privilegedagent.ReadFoundation(ctx, m)
	if err != nil {
		return nil, errors.New("foundation projection unavailable")
	}
	before, refs, err := portable.Applied(*current)
	if err != nil {
		return nil, errCoordInput
	}
	b, err := network.FoundationPorts()
	if err != nil {
		return nil, network.ErrRoleDeviceChanged
	}
	prefix := c.prefix(log.Next)
	if req.action == "inspect" {
		data, err := portable.Encode(before)
		if err != nil {
			return nil, errCoordInput
		}
		return foundationView{"idle", prefix, foundationInput{Ports: b, Candidate: data}}, nil
	}
	if in.ReplaceProfiles && !in.Linked {
		return nil, errCoordInput
	}
	if b != in.Ports {
		if req.action != "preview" && req.action != "exchange" {
			return nil, network.ErrRoleDeviceChanged
		}
		original, err := portable.Decode(in.Candidate)
		if err != nil || in.RemoveBridge || in.Linked || digestJSON(original.Canonical()) != digestJSON(before) {
			return nil, errCoordInput
		}
		rev, tx, err := m.ExchangeFoundation(ctx, in.Ports, req.revision)
		if err != nil {
			return nil, publicFoundationError(err)
		}
		if req.action == "preview" {
			gateway := foundationGateway(current.LAN)
			return foundationPreview{"exchange-preview", rev, rev[:16], []string{"ports"}, gateway, gateway, "https://127.0.0.1:8081/"}, nil
		}
		return tx, nil
	}
	if req.action == "exchange" {
		return nil, errCoordInput
	}
	doc, err := portable.Decode(in.Candidate)
	if err != nil {
		return nil, errCoordInput
	}
	requested := doc
	if in.Linked {
		doc, err = doc.ResolveLinked(before, in.ReplaceProfiles)
		if err != nil {
			return nil, errCoordInput
		}
	}
	next, err := foundationTarget(*current, doc, refs, in.RemoveBridge)
	if err != nil {
		return nil, err
	}
	diff, err := configplan.Compare(before, requested)
	if err != nil {
		return nil, errCoordInput
	}
	if in.RemoveBridge {
		diff.Rows = append(diff.Rows, configplan.Difference{Action: "delete", Path: "sections.network.bridge", Impact: configplan.Impact{Owner: "lan", Requires: []string{"ports", "wan"}}})
	}
	order, err := diff.PreparationOrder(map[string]bool{"ports": true, "wan": true, "lan": true, "provider": true})
	if err != nil || len(order) == 0 {
		return nil, errCoordInput
	}
	for _, owner := range order {
		switch owner {
		case "wan", "lan":
		case "dns", "reservations", "firewall", "routing":
			if !in.Linked {
				return nil, errCoordInput
			}
		default:
			return nil, errCoordInput
		}
	}
	f, err := m.PrepareFoundation(ctx, *current, b, next, in.Linked)
	if err != nil {
		return nil, publicFoundationError(err)
	}
	image := foundationImage{Plan: f, Before: digestJSON(before), After: digestJSON(doc.Canonical())}
	if data, err := json.Marshal(image); err != nil || len(data) > maxCoordImage {
		return nil, errCoordSpace
	}
	revision := digestJSON([]any{"foundation-v2", prefix, current.Generation, order, in.ReplaceProfiles, requested.Canonical(), image})
	if req.action == "preview" {
		return foundationPreview{"preview", revision, prefix, order, foundationGateway(f.NextLAN), foundationGateway(f.LAN), "https://" + network.LANHostname + ":" + network.LANPort + "/"}, nil
	}
	if req.revision != revision || req.id[:16] != prefix {
		return nil, errCoordBusy
	}
	return c.beginFoundation(ctx, m, req, log, image, nil)
}

func publicFoundationError(err error) error {
	for _, e := range []error{network.ErrRoleCables, network.ErrRoleSelection, network.ErrRoleRevision, network.ErrRoleExternalProfile, network.ErrRoleManagement, network.ErrRoleDeviceChanged, network.ErrWANMode, network.ErrLANRevision, network.ErrLANVLANConflict, network.ErrLANBridgeConflict, network.ErrStaticWANOverlap, network.ErrFoundation, network.ErrFirewallUnavailable} {
		if errors.Is(err, e) {
			return e
		}
	}
	return errors.New("unsupported foundation or dependency conflict")
}

func (c rehearsal) beginFoundation(ctx context.Context, m *network.StaticWANManager, req coordRequest, log coordLog, image foundationImage, file *fileDecision) (any, error) {
	if !c.free(filepath.Dir(c.active)) || c.initStore() != nil || !c.free(c.dir) {
		return nil, errCoordSpace
	}
	boot, _, err := c.trial.now()
	if err != nil || c.trial.available(req.id) != nil {
		return nil, errCoordRecovery
	}
	j := &coordJournal{File: file, Version: 1, ID: req.id, Revision: req.revision, Stage: "preparing", Order: []string{"foundation"}, Undo: []string{"foundation"}, OriginBoot: boot, Foundation: true, BaseRevision: image.Plan.Revision}
	if saveCoord(c.active, j) != nil {
		return nil, errCoordRecovery
	}
	data, err := json.Marshal(image)
	if err != nil || os.Mkdir(c.work(), 0700) != nil || syncCoordDir(c.dir) != nil || writeCoordImage(filepath.Join(c.work(), "foundation"), data) != nil || syncCoordDir(c.work()) != nil {
		return nil, errCoordSnapshot
	}
	j.Hashes = []string{fmt.Sprintf("%x", sha256.Sum256(data))}
	if _, err = c.readFoundationImage(j); err != nil || c.persistStage(j, "prepared") != nil {
		return nil, errCoordRecovery
	}
	boot, now, err := c.trial.now()
	if err != nil || boot != j.OriginBoot {
		return nil, errCoordRecovery
	}
	j.Window = &trialWindow{boot, now, now + foundationDurationUS}
	if j.File != nil {
		j.File.Deadline = time.Now().UTC().Add(time.Duration(foundationDurationUS) * time.Microsecond)
	}
	if c.persistStage(j, "arming") != nil || c.trial.arm(*j) != nil || c.trial.ready(*j) != nil {
		return nil, errCoordRecovery
	}
	// Re-observe after unit registration. No owner writes until the timer,
	// independent access and the target generation have all been rechecked.
	if c.verifyConfiguration(ctx, m, image, false) != nil || m.FoundationAccess(ctx) != nil || c.trial.ready(*j) != nil || c.trial.remaining(j.Window) < 60_000_000 {
		return nil, errCoordRecovery
	}
	if j.File != nil && time.Now().Unix() >= j.File.Expires {
		return nil, errFileStale
	}
	if c.persistStage(j, "applying") != nil {
		return nil, errCoordRecovery
	}
	if err = c.moveConfiguration(ctx, m, j, image, false); err != nil {
		if j.File != nil {
			j.File.Reason = "apply_failed"
		}
		recovery, done := context.WithTimeout(context.Background(), 45*time.Second)
		defer done()
		if _, restoreErr := c.decideFoundation(recovery, m, log, j, "cancel", foundationProof{}); restoreErr != nil {
			return nil, errCoordRecovery
		}
		return nil, err
	}
	if c.trial.ready(*j) != nil || c.trial.remaining(j.Window) <= 0 || c.persistStage(j, "waiting") != nil {
		return nil, errCoordRecovery
	}
	return j.reply(), nil
}

func (c rehearsal) readFoundationImage(j *coordJournal) (foundationImage, error) {
	var f foundationImage
	info, err := os.Lstat(c.work())
	if err != nil || !coordOwned(info, true) {
		return f, errCoordRecovery
	}
	data, err := readCoordBytes(filepath.Join(c.work(), "foundation"), maxCoordImage)
	if err != nil || len(j.Hashes) != 1 || fmt.Sprintf("%x", sha256.Sum256(data)) != j.Hashes[0] || json.Unmarshal(data, &f) != nil || f.Plan.Revision != j.BaseRevision || !validRevision(f.Before) || !validRevision(f.After) || f.Services != nil && (j.File == nil || !f.Services.valid(j.ID[:16])) {
		return f, errCoordRecovery
	}
	return f, nil
}

func (c rehearsal) verifyFoundation(ctx context.Context, m *network.StaticWANManager, f foundationImage, after bool) error {
	binding, err := network.FoundationPorts()
	if err != nil || binding != f.Plan.Binding {
		return network.ErrRoleDeviceChanged
	}
	current, err := privilegedagent.ReadFoundation(ctx, m)
	if err != nil {
		return errors.New("foundation readback failed")
	}
	doc, _, err := portable.Applied(*current)
	expected := f.Before
	if after {
		expected = f.After
	}
	if err != nil || digestJSON(doc) != expected {
		return errors.New("foundation re-export differs")
	}
	if err = m.CheckFoundationAccess(f.Plan, after); err != nil {
		return err
	}
	if err = m.CheckFoundation(ctx, *current); err != nil {
		return err
	}
	return m.CheckLinked(ctx, f.Plan, *current, after)
}

func (c rehearsal) moveFoundation(ctx context.Context, m *network.StaticWANManager, j *coordJournal, f foundationImage, undo bool) error {
	if err := m.FoundationFence(ctx, j.ID, f.Plan, true); err != nil {
		return errors.New("forwarding fence unavailable")
	}
	if err := m.InstallFoundation(ctx, f.Plan, undo); err != nil {
		return errors.New("profile transition failed")
	}
	// DHCP and IPv6 can become ready at different times after a boot.
	// Keep the fence and retry the owner's readback, not the profile writes.
	for attempt := 0; ; attempt++ {
		err := m.SettleFoundation(ctx, j.ID, f.Plan, undo)
		if err != nil {
			err = errors.New("uplink or routing not ready")
		} else {
			err = c.verifyFoundation(ctx, m, f, !undo)
		}
		if err == nil {
			break
		}
		if attempt >= 5 || ctx.Err() != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(750 * time.Millisecond):
		}
	}
	if !undo && (m.FoundationAccess(ctx) != nil || c.trial.ready(*j) != nil || c.trial.remaining(j.Window) <= 0) {
		return network.ErrRoleManagement
	}
	m.AnnounceFoundation(ctx, f.Plan, undo)
	return publicFenceResult(m.FoundationFence(ctx, j.ID, f.Plan, false))
}

func publicFenceResult(err error) error {
	if err != nil {
		return errors.New("forwarding fence remains")
	}
	return nil
}

func (c rehearsal) decideFoundation(ctx context.Context, m *network.StaticWANManager, log coordLog, j *coordJournal, action string, proof foundationProof) (coordReply, error) {
	var empty coordReply
	if j.closed() {
		if j.Stage == "confirmed" && j.publishNetwork() && m.PublishFoundation(j.ID, j.BaseRevision) != nil {
			return empty, errCoordRecovery
		}
		return c.finish(log, j)
	}
	if j.Window == nil {
		if action == "cancel" || action == "recover" {
			return c.cancel(log, j)
		}
		return empty, errCoordBusy
	}
	if action == "recover" && j.Stage == "waiting" && c.trial.remaining(j.Window) > 0 {
		return j.reply(), nil
	}
	f, err := c.readFoundationImage(j)
	if err != nil {
		return empty, errCoordRecovery
	}
	if action == "confirm" {
		if j.Stage != "waiting" {
			return empty, errCoordBusy
		}
		if (!f.Plan.Linked || proof.ClientVerified) && proof.TrustedHTTPS && proof.Gateway == foundationGateway(f.Plan.NextLAN) && m.FoundationAccess(ctx) == nil && c.verifyConfiguration(ctx, m, f, true) == nil && c.trial.ready(*j) == nil && c.trial.remaining(j.Window) > 0 {
			if c.persistStage(j, "confirmed") != nil || j.publishNetwork() && m.PublishFoundation(j.ID, j.BaseRevision) != nil {
				return empty, errCoordRecovery
			}
			return c.finish(log, j)
		}
	}
	if j.File != nil && j.File.Reason == "" {
		switch {
		case c.trial.remaining(j.Window) <= 0:
			j.File.Reason = "expired"
		case action == "cancel":
			j.File.Reason = "cancelled"
		case action == "confirm":
			j.File.Reason = "verification_failed"
		default:
			j.File.Reason = "interrupted"
		}
	}
	// The arming stage has no possible owner write. From applying onwards
	// compensate in reverse order even if the caller died between profiles.
	if j.Stage != "arming" {
		if j.Stage != "reverting" && c.persistStage(j, "reverting") != nil {
			return empty, errCoordRecovery
		}
		if err = c.moveConfiguration(ctx, m, j, f, true); err != nil {
			return empty, err
		}
	}
	if c.persistStage(j, "rolled-back") != nil {
		return empty, errCoordRecovery
	}
	return c.finish(log, j)
}

func (c rehearsal) startupFoundation(ctx context.Context) error {
	_, err := c.foundationLocked(ctx, coordRequest{action: "startup"}, foundationInput{}, foundationProof{})
	return err
}

func (c rehearsal) foundationLocked(ctx context.Context, req coordRequest, in foundationInput, proof foundationProof) (any, error) {
	log, j, err := c.readLog([]string{"foundation"})
	if err != nil {
		return nil, errCoordRecovery
	}
	if j != nil && (req.action == "inspect" || req.action == "startup" || j.ID == req.id) {
		if j.File != nil && (req.action == "confirm" || req.action == "apply") {
			return nil, errCoordBusy
		}
		if req.action == "apply" && j.Revision != req.revision {
			return nil, errCoordBusy
		}
		switch req.action {
		case "inspect", "status", "apply":
			return j.reply(), nil
		case "startup":
			boot, _, err := c.trial.now()
			if err != nil {
				return nil, errCoordRecovery
			}
			if boot == j.OriginBoot && !j.closed() && (j.File == nil || j.Stage == "waiting") && (j.Window == nil || c.trial.remaining(j.Window) > 0) {
				return j.reply(), nil
			}
			req.action = "recover"
		}
		m, err := network.NewFoundationManager()
		if err != nil {
			return nil, errCoordRecovery
		}
		var reply coordReply
		var result error
		err = m.WithFoundationRecovery(func() error {
			decide := func() error {
				reply, result = c.decideFoundation(ctx, m, log, j, req.action, proof)
				return result
			}
			if j.File != nil {
				return proxy.WithGenerationWrite(decide)
			}
			return decide()
		})
		if err != nil && result == nil {
			return nil, errCoordBusy
		}
		return reply, result
	}
	for _, r := range log.Closed {
		if r.ID == req.id {
			if req.action == "apply" && r.Revision != req.revision {
				return nil, errCoordBusy
			}
			return r.reply(), nil
		}
	}
	if j != nil {
		return nil, errCoordBusy
	}
	if req.action != "inspect" && req.action != "preview" && req.action != "apply" && req.action != "exchange" {
		return nil, errCoordInput
	}
	if _, err = os.Lstat(filepath.Join(c.state, restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
		return nil, errCoordBusy
	}
	var reply any
	err = c.withOwners(req.action == "apply" || req.action == "exchange", func(_ *network.NetworkTransaction) error {
		m, err := network.NewFoundationManager()
		if err != nil {
			return errCoordRecovery
		}
		reply, err = c.planFoundation(ctx, m, req, in, log)
		return err
	})
	return reply, err
}

func runFoundation(c rehearsal, args []string, in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("network foundation requires root")
	}
	var req coordRequest
	var input foundationInput
	var proof foundationProof
	switch {
	case len(args) == 1 && (args[0] == "inspect" || args[0] == "preview"):
		req.action = args[0]
	case len(args) == 2 && args[0] == "exchange" && validRevision(args[1]):
		req.action, req.revision = "exchange", args[1]
	case len(args) == 3 && args[0] == "apply" && privilegedagent.ValidRestoreID(args[1]) && validRevision(args[2]):
		req = coordRequest{args[0], args[1], args[2]}
	case len(args) == 2 && privilegedagent.ValidRestoreID(args[1]) && slices.Contains([]string{"status", "cancel", "confirm", "recover"}, args[0]):
		req.action, req.id = args[0], args[1]
	default:
		return errCoordInput
	}
	if req.action == "preview" || req.action == "apply" || req.action == "exchange" {
		if foundationRead(in, portable.Limit+2048, &input) != nil {
			return errCoordInput
		}
	}
	if req.action == "confirm" && foundationRead(in, 512, &proof) != nil {
		return errCoordInput
	}
	unlock, err := lockStateMode(c.state, true, true)
	if err != nil {
		return errCoordBusy
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	reply, err := c.foundationLocked(ctx, req, input, proof)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(reply)
}
