package network

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/coordgate"
)

type transactionStage string

const (
	prepared    transactionStage = "prepared"
	applying    transactionStage = "applying"
	pending     transactionStage = "pending"
	confirmed   transactionStage = "confirmed"
	rollingBack transactionStage = "rolling-back"
	rolledBack  transactionStage = "rolled-back"
	failed      transactionStage = "failed"

	journalFile = "network-transaction.json"
)

var errJournalUnavailable = errors.New("network transaction journal unavailable")

// A single record is shared by the managers and timer workers under wan.lock.
// Revisions track committed network transactions independently of desired drafts.
type transactionJournal struct {
	Version           int              `json:"version"`
	ID                string           `json:"id"`
	Kind              string           `json:"kind"`
	BaseRevision      uint64           `json:"base_revision"`
	CandidateRevision uint64           `json:"candidate_revision"`
	Deadline          time.Time        `json:"deadline"`
	Stage             transactionStage `json:"stage"`
}

// TransactionStatus is the read-only projection of the durable journal.
type TransactionStatus struct {
	ServerTime  time.Time           `json:"server_time"`
	Transaction *NetworkTransaction `json:"transaction"`
	CanConfirm  bool                `json:"can_confirm"`
}

type NetworkTransaction struct {
	ID                string           `json:"id"`
	Kind              string           `json:"kind"`
	BaseRevision      uint64           `json:"base_revision"`
	CandidateRevision uint64           `json:"candidate_revision"`
	Deadline          time.Time        `json:"deadline"`
	Stage             transactionStage `json:"stage"`
}

func (m *StaticWANManager) TransactionStatus() (TransactionStatus, error) {
	// Writers replace the complete record atomically under wan.lock. Reading
	// one snapshot also works during a slow apply or rollback.
	j, err := readTransactionJournal(m.statePath)
	status := TransactionStatus{ServerTime: m.now().UTC()}
	if err != nil || j == nil {
		return status, err
	}
	status.Transaction = &NetworkTransaction{
		ID: j.ID, Kind: j.Kind, BaseRevision: j.BaseRevision,
		CandidateRevision: j.CandidateRevision, Deadline: j.Deadline, Stage: j.Stage,
	}
	status.CanConfirm = (j.Kind == "static-wan" || j.Kind == "wan-line" || j.Kind == "pppoe" || j.Kind == "roles") &&
		j.Stage == pending && status.ServerTime.Before(j.Deadline)
	return status, nil
}

func readTransactionJournal(state string) (*transactionJournal, error) {
	path := filepath.Join(filepath.Dir(state), journalFile)
	data, exists, _, err := readStaticWANFile(path)
	if err != nil {
		return nil, errJournalUnavailable
	}
	if !exists {
		return nil, nil
	}
	var journal transactionJournal
	if json.Unmarshal(data, &journal) != nil || journal.Version != 1 ||
		!validStaticWANTransactionID(journal.ID) || journal.Deadline.IsZero() ||
		journal.CandidateRevision == 0 || journal.CandidateRevision != journal.BaseRevision+1 {
		return nil, errJournalUnavailable
	}
	switch journal.Kind {
	case "static-wan", "wan-line", "lan", "lan-dns", "firewall", "firewall-rules", "routing", "pppoe", "roles", dhcpReleaseKind:
	default:
		return nil, errJournalUnavailable
	}
	switch journal.Stage {
	case prepared, applying, pending, confirmed, rollingBack, rolledBack, failed:
		return &journal, nil
	default:
		return nil, errJournalUnavailable
	}
}

func (j *transactionJournal) terminal() bool {
	return j.Stage == confirmed || j.Stage == rolledBack
}

func beginTransactionJournal(state, id, kind string, deadline time.Time) (*transactionJournal, error) {
	if err := requireStableNetwork(state); err != nil {
		return nil, err
	}
	previous, err := readTransactionJournal(state)
	if err != nil {
		return nil, err
	}
	var base uint64
	if previous != nil {
		if !previous.terminal() {
			return nil, ErrStaticWANPending
		}
		base = previous.BaseRevision
		if previous.Stage == confirmed {
			base = previous.CandidateRevision
		}
	}
	if base == ^uint64(0) {
		return nil, errJournalUnavailable
	}
	j := &transactionJournal{Version: 1, ID: id, Kind: kind, BaseRevision: base,
		CandidateRevision: base + 1, Deadline: deadline.UTC()}
	if err := j.set(state, prepared); err != nil {
		return nil, err
	}
	return j, nil
}

// requireStableNetwork must run under wan.lock when used to authorize writes.
func requireStableNetwork(state string) error {
	if coordgate.Blocked() || restoredNetworkHeld(filepath.Dir(state)) {
		return ErrStaticWANPending
	}
	held, err := (&StaticWANManager{statePath: state}).RoleLANHeld()
	if err != nil {
		return err
	}
	if held {
		return ErrStaticWANPending
	}
	return requireIdleTransactions(state)
}

func requireIdleTransactions(state string) error {
	parent := filepath.Dir(state)
	for _, path := range []string{state, filepath.Join(parent, "wan-static"), filepath.Join(parent, "wan-pppoe")} {
		active, err := (&StaticWANManager{statePath: path}).hasPendingTransaction()
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if active {
			return ErrStaticWANPending
		}
	}
	return nil
}

func removeTransactionSnapshot(directory string, names ...string) error {
	info, err := os.Lstat(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return errJournalUnavailable
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !slices.Contains(names, entry.Name()) && !strings.HasPrefix(entry.Name(), ".router-wan-") {
			return errJournalUnavailable
		}
		if err := removeRegularFile(filepath.Join(directory, entry.Name())); err != nil {
			return err
		}
	}
	err = os.Remove(directory)
	// On Windows a reader such as the indexer can briefly delay deletion of
	// files already unlinked above. The appliance uses the Linux path.
	for attempt := 0; runtime.GOOS == "windows" && err != nil && attempt < 4; attempt++ {
		time.Sleep(10 * time.Millisecond)
		err = os.Remove(directory)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncTransactionDirectory(filepath.Dir(directory))
}

func (j *transactionJournal) set(state string, stage transactionStage) error {
	next := *j
	next.Stage = stage
	if err := writeJSONFile(filepath.Join(filepath.Dir(state), journalFile), next); err != nil {
		return errJournalUnavailable
	}
	*j = next
	return nil
}

func syncTransactionDirectory(path string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func syncTransactionSnapshot(state, directory string) error {
	if err := syncTransactionDirectory(directory); err != nil {
		return err
	}
	return syncTransactionDirectory(state)
}

func matchingJournal(state, id string, pppoe bool) (*transactionJournal, error) {
	j, err := readTransactionJournal(state)
	if j == nil || err != nil {
		return j, err
	}
	if j.ID == id && (j.Kind == "pppoe") == pppoe {
		return j, nil
	}
	if !j.terminal() {
		return nil, errJournalUnavailable
	}
	return nil, nil
}

func (r staticWANRecord) kind() string {
	switch {
	case r.Line != nil:
		return "wan-line"
	case r.LAN != nil:
		return "lan"
	case r.DNS:
		return "lan-dns"
	case r.FirewallRules:
		return "firewall-rules"
	case r.Routing:
		return "routing"
	case r.FirewallExpiry != nil:
		return "firewall"
	default:
		return "static-wan"
	}
}

// completeRollback is called only under wan.lock. A prepared snapshot has
// never been applied. Terminal decisions survive failure to stop a timer or
// delete a legacy snapshot, and a late timer never reverses confirmation.
func completeRollback(state string, j *transactionJournal, restore func() error, cleanup func() error) error {
	if !j.terminal() && j.Stage != prepared {
		if err := j.set(state, rollingBack); err != nil {
			return err
		}
		if err := restore(); err != nil {
			return errors.Join(err, j.set(state, failed))
		}
	}
	if !j.terminal() {
		if err := j.set(state, rolledBack); err != nil {
			return err
		}
	}
	return cleanup()
}

func recoverTransactionJournal(ctx context.Context, state string, pppoe bool, rollback func(context.Context, string) error) error {
	// Do not take wan.lock here. The selected rollback/confirm entry point
	// rechecks the journal under the lock before changing anything.
	j, err := readTransactionJournal(state)
	if err != nil || j == nil || j.Kind == "roles" || j.Kind == dhcpReleaseKind || (j.Kind == "pppoe") != pppoe {
		return err
	}
	_, statErr := os.Lstat(filepath.Join(state, j.ID))
	if j.terminal() && errors.Is(statErr, fs.ErrNotExist) {
		return nil
	}
	return rollback(ctx, j.ID)
}

// SystemMaintenanceReady is advisory for display. Writes recheck under both locks.
func (m *StaticWANManager) SystemMaintenanceReady() error { return requireStableNetwork(m.statePath) }
