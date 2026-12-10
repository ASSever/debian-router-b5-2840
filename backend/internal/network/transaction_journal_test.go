package network

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var journalFixtureConfig = StaticWANConfig{
	Address: "198.51.100.2/24", Gateway: "198.51.100.1", DNS: []string{"198.51.100.3"},
}

const journalFixtureOriginal = "[Match]\nName=enp1s0\n\n[Network]\nDHCP=ipv4\n"

func journalFixture(t *testing.T, run commandRunner) *StaticWANManager {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "10-wan.network")
	if err := os.WriteFile(path, []byte(journalFixtureOriginal), 0640); err != nil {
		t.Fatal(err)
	}
	m := newStaticWANManagerForTest(path, filepath.Join(root, "wan-static"), run,
		func(string) (ActiveNetworkStatus, error) {
			return ActiveNetworkStatus{LinkState: "carrier", Addresses: []string{journalFixtureConfig.Address},
				Gateway: journalFixtureConfig.Gateway, DNS: journalFixtureConfig.DNS}, nil
		})
	m.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	if err := m.ensureStateDirectory(); err != nil {
		t.Fatal(err)
	}
	return m
}

func journalCommand(_ context.Context, _ string, args ...string) (string, error) {
	if strings.Contains(strings.Join(args, " "), "ActiveState") {
		return "active", nil
	}
	return "", nil
}

func checkJournalStage(t *testing.T, m *StaticWANManager, stage transactionStage) {
	t.Helper()
	j, err := readTransactionJournal(m.statePath)
	if err != nil || j == nil || j.Stage != stage {
		t.Fatalf("journal stage %+v, want %s: %v", j, stage, err)
	}
}

func TestJournalStatusPreservesPendingUntilObservedRollback(t *testing.T) {
	m := journalFixture(t, journalCommand)
	ctx := context.Background()
	if status, err := m.TransactionStatus(); err != nil || status.Transaction != nil || status.CanConfirm || !status.ServerTime.Equal(m.now()) {
		t.Fatalf("empty status: %+v, %v", status, err)
	}
	transaction, err := m.Apply(ctx, journalFixtureConfig)
	if err != nil {
		t.Fatal(err)
	}
	status, err := m.TransactionStatus()
	if err != nil || status.Transaction == nil || !status.CanConfirm {
		t.Fatalf("pending status: %+v, %v", status, err)
	}
	if got := status.Transaction; got.ID != transaction.ID || got.Kind != "static-wan" ||
		got.Stage != pending || !got.Deadline.Equal(transaction.ExpiresAt) ||
		got.BaseRevision != 0 || got.CandidateRevision != 1 {
		t.Fatalf("pending transaction: %+v", got)
	}
	if _, err := m.Apply(ctx, journalFixtureConfig); !errors.Is(err, ErrStaticWANPending) {
		t.Fatalf("conflicting apply: %v", err)
	}
	m.now = func() time.Time { return transaction.ExpiresAt.Add(time.Second) }
	status, err = m.TransactionStatus()
	if err != nil || status.Transaction == nil || status.Transaction.Stage != pending || status.CanConfirm {
		t.Fatalf("expired status: %+v, %v", status, err)
	}
	if err := m.RollbackFromTimer(ctx, transaction.ID); err != nil {
		t.Fatal(err)
	}
	status, err = m.TransactionStatus()
	if err != nil || status.Transaction == nil || status.Transaction.ID != transaction.ID || status.Transaction.Stage != rolledBack || status.CanConfirm {
		t.Fatalf("rollback status: %+v, %v", status, err)
	}
	data, err := os.ReadFile(m.configPath)
	if err != nil || string(data) != journalFixtureOriginal {
		t.Fatalf("WAN profile after expiry: %q, %v", data, err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(m.statePath), journalFile), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.TransactionStatus(); !errors.Is(err, errJournalUnavailable) {
		t.Fatalf("invalid journal: %v", err)
	}
}

func TestJournalRecoversInterruptionBeforeAndAfterWrite(t *testing.T) {
	for _, stage := range []transactionStage{prepared, applying} {
		t.Run(string(stage), func(t *testing.T) {
			m := journalFixture(t, journalCommand)
			id, err := newStaticWANTransactionID()
			if err != nil {
				t.Fatal(err)
			}
			j, err := beginTransactionJournal(m.statePath, id, "static-wan", m.now().Add(staticWANDelay))
			if err != nil {
				t.Fatal(err)
			}
			if stage == applying {
				if err := m.prepareSnapshot(filepath.Join(m.statePath, id), staticWANRecord{Config: journalFixtureConfig}, m.configPath); err != nil {
					t.Fatal(err)
				}
				if err := j.set(m.statePath, applying); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(m.configPath, []byte("interrupted candidate"), 0644); err != nil {
					t.Fatal(err)
				}
			} else {
				directory := filepath.Join(m.statePath, id)
				if err := os.Mkdir(directory, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(directory, ".router-wan-123"), []byte("partial"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.WithStableBackupConfig(func() error { t.Fatal("backup ran during a transition"); return nil }); !errors.Is(err, ErrStaticWANPending) {
				t.Fatalf("backup/restore guard: %v", err)
			}
			if err := m.RecoverPending(t.Context()); err != nil {
				t.Fatal(err)
			}
			contents, err := os.ReadFile(m.configPath)
			if err != nil || string(contents) != journalFixtureOriginal {
				t.Fatalf("restore differs: %v", err)
			}
			checkJournalStage(t, m, rolledBack)
			if err := m.Rollback(t.Context(), id); err != nil {
				t.Fatalf("repeat rollback: %v", err)
			}
			if err := m.Confirm(t.Context(), id); err == nil {
				t.Fatal("rolled back transaction confirmed")
			}
		})
	}
}

func TestJournalCommitSurvivesTimerCancellationFailure(t *testing.T) {
	m := journalFixture(t, func(ctx context.Context, command string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "LoadState") {
			return "", errors.New("injected manager failure")
		}
		return journalCommand(ctx, command, args...)
	})
	txn, err := m.Apply(t.Context(), journalFixtureConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Confirm(t.Context(), txn.ID); err == nil {
		t.Fatal("cancellation failure was reported as success")
	}
	checkJournalStage(t, m, confirmed)
	if err := m.RollbackFromTimer(t.Context(), txn.ID); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(m.configPath)
	want, _ := RenderStaticWAN(journalFixtureConfig)
	if err != nil || string(got) != string(want) {
		t.Fatal("timer rewrote a confirmed candidate")
	}
}

func TestJournalSerializesConfirmAndTimer(t *testing.T) {
	m := journalFixture(t, journalCommand)
	txn, err := m.Apply(t.Context(), journalFixtureConfig)
	if err != nil {
		t.Fatal(err)
	}
	checkJournalStage(t, m, pending)
	var wg sync.WaitGroup
	var confirmErr, timerErr error
	start := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		confirmErr = m.Confirm(t.Context(), txn.ID)
	}()
	go func() {
		defer wg.Done()
		<-start
		timerErr = m.RollbackFromTimer(t.Context(), txn.ID)
	}()
	close(start)
	wg.Wait()
	if timerErr != nil {
		t.Fatal(timerErr)
	}
	contents, err := os.ReadFile(m.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if confirmErr == nil {
		checkJournalStage(t, m, confirmed)
		want, _ := RenderStaticWAN(journalFixtureConfig)
		if string(contents) != string(want) || m.Confirm(t.Context(), txn.ID) != nil {
			t.Fatal("late timer or repeated confirm changed committed state")
		}
	} else {
		checkJournalStage(t, m, rolledBack)
		if string(contents) != journalFixtureOriginal {
			t.Fatal("timer failed to restore original")
		}
	}
}

func TestJournalWaitsForVerifiedRecoveryAfterFailure(t *testing.T) {
	unavailable := true
	m := journalFixture(t, func(ctx context.Context, command string, args ...string) (string, error) {
		if unavailable && command == "/usr/bin/networkctl" {
			return "", errors.New("injected reload failure")
		}
		return journalCommand(ctx, command, args...)
	})
	if _, err := m.Apply(t.Context(), journalFixtureConfig); err == nil {
		t.Fatal("injected reload failure was accepted")
	}
	checkJournalStage(t, m, failed)
	if err := requireStableNetwork(m.statePath); !errors.Is(err, ErrStaticWANPending) {
		t.Fatalf("unknown state allowed an operation: %v", err)
	}
	unavailable = false
	if err := m.RecoverPending(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkJournalStage(t, m, rolledBack)
	if err := requireStableNetwork(m.statePath); err != nil {
		t.Fatal(err)
	}
}

func TestJournalRecoversLANDNSAndExcludesRestore(t *testing.T) {
	m := journalFixture(t, journalCommand)
	original := []byte("{\"primary\":\"198.51.100.3\"}")
	path := m.dnsSettingsPath()
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	id, err := newStaticWANTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	hold := filepath.Join(filepath.Dir(m.statePath), "restore-journal.json")
	if err := os.WriteFile(hold, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := beginTransactionJournal(m.statePath, id, "lan-dns", m.now().Add(time.Minute)); !errors.Is(err, ErrStaticWANPending) {
		t.Fatalf("active restore allowed network write: %v", err)
	}
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	j, err := beginTransactionJournal(m.statePath, id, "lan-dns", m.now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.prepareSnapshot(filepath.Join(m.statePath, id), staticWANRecord{DNS: true}, path); err != nil {
		t.Fatal(err)
	}
	if err := j.set(m.statePath, applying); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{\"primary\":\"203.0.113.3\"}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.RecoverPending(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkJournalStage(t, m, rolledBack)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != string(original) {
		t.Fatalf("DNS snapshot differed: %v", err)
	}
	entries, err := os.ReadDir(m.statePath)
	if err != nil || len(entries) != 0 {
		t.Fatalf("r71 must see no pending snapshots after recovery: %v %v", entries, err)
	}
}
