package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

var (
	errFileStale   = errors.New("preview_stale")
	errFileMissing = errors.New("operation_missing")
	errFileProof   = errors.New("readback_required")
)

// The ledger retains fixed classifications, not the uploaded document,
// credentials, request addresses, session or readback token.
type fileDecision struct {
	Key, Connection   string
	Classes, Reason   string
	Gateway, Previous string
	Network           bool
	Expires           int64
	Deadline          time.Time
}

func fileCoordinator() rehearsal {
	c := foundationCoordinator()
	c.dir = agent.FileOperationDir
	c.file = true
	return c
}

func (d fileDecision) validReceipt() bool {
	if d.Gateway != "" || d.Previous != "" || d.Connection != "" || d.Network || d.Expires != 0 {
		return false
	}
	return d.validMetadata()
}

func (d fileDecision) validMetadata() bool {
	return validRevision(d.Key) && d.validChanges()
}

func (d fileDecision) validChanges() bool {
	if d.Classes == "" || len(d.Classes) > 256 {
		return false
	}
	for _, class := range strings.Split(d.Classes, ",") {
		if !slices.Contains(strings.Fields("wan lan dns reservations firewall routing devices panel monitoring mqtt schedule sqm units"), class) {
			return false
		}
	}
	return slices.Contains([]string{"", "apply_failed", "expired", "cancelled", "verification_failed", "interrupted", "preparation_failed"}, d.Reason)
}

func (d fileDecision) valid() bool {
	return validRevision(d.Key) && validRevision(d.Connection) && d.validPlan()
}

func (d fileDecision) validPlan() bool {
	if d.Expires <= 0 {
		return false
	}
	for _, address := range []string{d.Gateway, d.Previous} {
		ip, err := netip.ParseAddr(address)
		if err != nil || !ip.Is4() || ip.IsLoopback() {
			return false
		}
	}
	return d.validChanges()
}

func (j coordJournal) publishNetwork() bool { return j.File == nil || j.File.Network }

func (c rehearsal) fileResult(id, stage string, d *fileDecision, window *trialWindow) *agent.FileStatus {
	if stage == "" || stage == "cancelling" {
		stage = "cancelled"
	}
	seq, _ := strconv.ParseUint(id[:16], 16, 64)
	result := &agent.FileStatus{Stage: stage, ID: id, Revision: strconv.FormatUint(seq&((1<<60)-1), 10), Now: time.Now().UTC(), Classes: strings.Split(d.Classes, ","), Gateway: d.Gateway, Previous: d.Previous, Reason: d.Reason}
	if window != nil {
		end := result.Now.Add(time.Duration(c.trial.remaining(window)) * time.Microsecond)
		result.Deadline = &end
	} else if !d.Deadline.IsZero() {
		result.Deadline = &d.Deadline
	}
	return result
}

func (c rehearsal) fileLookup(q agent.FileCommand, log coordLog, j *coordJournal) (*agent.FileStatus, error) {
	matches := func(id string, d *fileDecision) bool {
		if d == nil {
			return false
		}
		if q.Key != "" {
			return q.Key == d.Key
		}
		return q.ID == id || q.Action == "status" && q.ID == ""
	}
	if j != nil && matches(j.ID, j.File) {
		stage := j.Stage
		if j.closed() {
			stage = "finalizing"
		}
		return c.fileResult(j.ID, stage, j.File, j.Window), nil
	}
	for i := len(log.Closed) - 1; i >= 0; i-- {
		r := log.Closed[i]
		if matches(r.ID, r.File) {
			return c.fileResult(r.ID, r.Outcome, r.File, nil), nil
		}
	}
	if j != nil && q.Key != "" {
		return nil, errCoordBusy
	}
	if q.Action == "status" && q.ID == "" {
		return &agent.FileStatus{Stage: "idle", Now: time.Now().UTC()}, nil
	}
	return nil, errFileMissing
}

func (c rehearsal) fileOperation(ctx context.Context, q agent.FileCommand) (*agent.FileStatus, error) {
	// Preview shares the comparison request's read barrier. Only the
	// exclusive path below can start, decide or recover an operation.
	unlock, err := lockStateMode(c.state, q.Action != "preview", true)
	if err != nil {
		return nil, errCoordBusy
	}
	defer unlock()
	log, j, err := c.readLog([]string{"foundation"})
	if err != nil {
		return nil, errCoordBusy
	}
	if q.Action == "preview" {
		if j != nil {
			return nil, errCoordBusy
		}
		err := withConfigurationOwners(false, true, func(_ *network.NetworkTransaction) error {
			m, e := network.NewFoundationManager()
			if e != nil {
				return errCoordBusy
			}
			_, _, e = c.planFileOperation(ctx, m, log, q)
			return e
		})
		if err != nil {
			return nil, err
		}
		return &agent.FileStatus{Stage: "ready", Now: time.Now().UTC()}, nil
	}
	found, err := c.fileLookup(q, log, j)
	if errors.Is(err, errFileMissing) && q.Action == "apply" && j == nil {
		if _, e := os.Lstat(filepath.Join(c.state, restoreJournalName)); !errors.Is(e, os.ErrNotExist) {
			return nil, errCoordBusy
		}
		err = withConfigurationOwners(true, true, func(_ *network.NetworkTransaction) error {
			m, e := network.NewFoundationManager()
			if e != nil {
				return errCoordRecovery
			}
			image, meta, e := c.planFileOperation(ctx, m, log, q)
			if e != nil {
				return e
			}
			return c.applyPlannedFile(ctx, m, log, q, image, meta)
		})
	} else if err == nil && j != nil && found.ID == j.ID && (q.Action == "confirm" || q.Action == "cancel" || q.Action == "status") {
		m, e := network.NewFoundationManager()
		if e != nil {
			return nil, errCoordRecovery
		}
		var decisionErr error
		err = m.WithFoundationRecovery(func() error {
			return proxy.WithGenerationWrite(func() error {
				if q.Action == "status" {
					if j.Stage == "waiting" && c.trial.remaining(j.Window) > 0 {
						image, e := c.readFoundationImage(j)
						found.Verified = e == nil && m.FoundationAccess(ctx) == nil && c.verifyConfiguration(ctx, m, image, true) == nil && c.trial.ready(*j) == nil && c.trial.remaining(j.Window) > 0
					}
					return nil
				}
				if q.Action == "confirm" && (q.Connection == j.File.Connection || q.Gateway != j.File.Gateway) {
					return errFileProof
				}
				_, decisionErr = c.decideFoundation(ctx, m, log, j, q.Action, foundationProof{Gateway: q.Gateway, TrustedHTTPS: true, ClientVerified: true})
				return decisionErr
			})
		})
		if errors.Is(err, errFileProof) {
			return nil, errFileProof
		}
		if err != nil && decisionErr == nil {
			return nil, errCoordBusy
		}
		if q.Action == "status" {
			// Runtime checks can consume seconds. Report a fresh remaining time.
			refreshed := c.fileResult(j.ID, found.Stage, j.File, j.Window)
			refreshed.Verified = found.Verified && refreshed.Deadline != nil && refreshed.Deadline.After(refreshed.Now)
			return refreshed, nil
		}
	} else {
		return found, err
	}
	if err != nil {
		return nil, err
	}
	// Never infer success from the worker exit or the requested decision.
	log, j, err = c.readLog([]string{"foundation"})
	if err != nil {
		return nil, errCoordRecovery
	}
	return c.fileLookup(q, log, j)
}

func runFileWorker(in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 || proxyStateDirectory() != factoryState {
		return errCoordInput
	}
	raw, err := io.ReadAll(io.LimitReader(in, (2<<20)+2049))
	var q agent.FileCommand
	if err != nil || len(raw) > (2<<20)+2048 || strictServiceJSON(raw, &q) != nil || !q.Valid() {
		return errCoordInput
	}
	ctx, cancel := context.WithTimeout(context.Background(), 42*time.Second)
	defer cancel()
	result, err := fileCoordinator().fileOperation(ctx, q)
	var code string
	switch {
	case err == nil:
	case errors.Is(err, errFileStale), errors.Is(err, errFileMissing), errors.Is(err, errFileProof):
		code = err.Error()
	case errors.Is(err, errCoordBusy):
		code = "configuration_busy"
	case errors.Is(err, errServicePlan):
		code = "unsupported_change"
	default:
		code = "operation_unknown"
	}
	return json.NewEncoder(out).Encode(struct {
		Error  string
		Result *agent.FileStatus
	}{code, result})
}

// Both the panel and local restore hold the same locks through admission,
// including when an interruption must be reconciled before the timer exists.
func (c rehearsal) applyPlannedFile(ctx context.Context, m *network.StaticWANManager, log coordLog, q agent.FileCommand, image foundationImage, meta *fileDecision) error {
	var nonce [8]byte
	rand.Read(nonce[:])
	req := coordRequest{action: "apply", id: c.prefix(log.Next) + hex.EncodeToString(nonce[:]), revision: digestJSON([]any{image, meta})}
	_, e := c.beginFoundation(ctx, m, req, log, image, meta)
	if e == nil {
		return nil
	}
	// Reconcile failures before arming too. A never-started change has
	// no timer, and must not strand the shared admission gate.
	updated, partial, readErr := c.readLog([]string{"foundation"})
	if readErr != nil {
		return errCoordRecovery
	}
	if partial == nil {
		if _, readErr = c.fileLookup(q, updated, nil); readErr == nil {
			return nil
		}
		return e
	}
	if partial.ID != req.id || partial.File == nil {
		return errCoordRecovery
	}
	if !partial.closed() {
		if partial.File.Reason == "" {
			partial.File.Reason = "preparation_failed"
		}
		_, readErr = c.decideFoundation(ctx, m, updated, partial, "cancel", foundationProof{})
		if readErr != nil {
			return errCoordRecovery
		}
	}
	return nil
}
