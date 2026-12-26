package network

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func roleGuardFixture(t *testing.T) (*StaticWANManager, *transactionJournal, RolePlan) {
	t.Helper()
	dir := t.TempDir()
	m := newStaticWANManagerForTest("", filepath.Join(dir, "wan-static"), nil, nil)
	current := roles.LegacyB5()
	next := current
	next.WAN, next.LAN = current.LAN, current.WAN
	plan := RolePlan{Current: current, Candidate: next}
	id := strings.Repeat("a", 32)
	if err := os.Mkdir(filepath.Dir(m.roleChangePath(id)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONFile(m.roleChangePath(id), roleChangeRecord{Plan: plan}); err != nil {
		t.Fatal(err)
	}
	j, err := beginTransactionJournal(m.statePath, id, "roles", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return m, j, plan
}

func TestManagementRolesFollowDurableDecisionAndLANHold(t *testing.T) {
	m, j, plan := roleGuardFixture(t)
	for _, stage := range []transactionStage{prepared, applying, pending, rollingBack, failed, rolledBack, confirmed} {
		if err := j.set(m.statePath, stage); err != nil {
			t.Fatal(err)
		}
		for _, assignment := range []roles.Resolver{plan.Current, plan.Candidate} {
			got, err := m.ManagementRoles(assignment)
			if stage == confirmed && assignment != plan.Candidate {
				if !errors.Is(err, ErrRoleReadback) {
					t.Fatal("confirmed assignment mismatch accepted")
				}
				continue
			}
			if err != nil || got.Resolver != assignment || got.Restricted == j.terminal() {
				t.Fatalf("stage %s: %+v, %v", stage, got, err)
			}
			if !got.Restoring {
				t.Fatalf("wrong device availability check for %s", stage)
			}
		}
	}
	if err := os.Remove(m.roleChangePath(j.ID)); err != nil {
		t.Fatal(err)
	}
	if state, err := m.ManagementRoles(plan.Candidate); err != nil || state.Restoring {
		t.Fatalf("ordinary presence checks not restored: %+v, %v", state, err)
	}
	if err := writeAtomicFile(m.roleLANHoldPath(), []byte(plan.Current.LAN+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if state, err := m.ManagementRoles(plan.Current); err != nil || !state.Restricted {
		t.Fatalf("quarantined LAN: %+v, %v", state, err)
	}
	if _, err := m.ManagementRoles(plan.Candidate); !errors.Is(err, ErrRoleReadback) {
		t.Fatal("inconsistent LAN isolation accepted")
	}
}

func TestManagementRolesRejectUnusableTransition(t *testing.T) {
	m, j, plan := roleGuardFixture(t)
	invalid := plan.Current
	invalid.Management = "external0"
	if _, err := m.ManagementRoles(invalid); !errors.Is(err, ErrRoleReadback) {
		t.Fatal("unexpected interface accepted")
	}
	if err := os.Remove(m.roleChangePath(j.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ManagementRoles(plan.Current); err == nil {
		t.Fatal("missing recovery record accepted")
	}
	if err := writeAtomicFile(filepath.Join(filepath.Dir(m.statePath), journalFile), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ManagementRoles(plan.Current); !errors.Is(err, errJournalUnavailable) {
		t.Fatal("malformed journal accepted")
	}
}

func TestRoleChangeConflictsWithFirewallAndRetriesGuardAfterDecision(t *testing.T) {
	m, j, plan := roleGuardFixture(t)
	ctx := context.Background()
	if err := m.DisableFirewall(ctx); !errors.Is(err, ErrStaticWANPending) {
		t.Fatalf("second writer: %v", err)
	}
	if _, err := m.ApplyFirewall(ctx, nil); !errors.Is(err, ErrStaticWANPending) {
		t.Fatalf("second writer: %v", err)
	}
	if _, err := m.ApplyFirewallRules(ctx, FirewallRules{}); !errors.Is(err, ErrStaticWANPending) {
		t.Fatalf("rule reload: %v", err)
	}
	m.executable = "/opt/debian-router-b5-2840/releases/lab/router-agent"
	calls := 0
	m.run = func(_ context.Context, name string, args ...string) (string, error) {
		calls++
		if name != "/usr/bin/systemd-run" || args[len(args)-1] != "apply" {
			t.Fatal("unexpected command")
		}
		if state, err := m.ManagementRoles(plan.Current); err != nil || state.Restricted {
			t.Fatal("attempt to release management before durable decision")
		}
		if calls == 1 {
			return "", errors.New("injected failure")
		}
		return "", nil
	}
	if err := m.finishRoleChange(ctx, j, rolledBack); !errors.Is(err, ErrRoleManagement) {
		t.Fatalf("unexpected result: %v", err)
	}
	if _, err := m.readRoleChange(j.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := beginTransactionJournal(m.statePath, strings.Repeat("b", 32), "firewall", time.Now().Add(time.Minute)); !errors.Is(err, ErrStaticWANPending) {
		t.Fatalf("new writer could replace interrupted cleanup: %v", err)
	}
	if recovering, err := m.RecoverRoles(ctx); err != nil || recovering {
		t.Fatalf("terminal recovery: %t, %v", recovering, err)
	}
	if _, err := os.Stat(m.roleChangePath(j.ID)); !errors.Is(err, os.ErrNotExist) || calls != 2 {
		t.Fatal("retry did not complete cleanup")
	}
	if err := requireStableNetwork(m.statePath); err != nil {
		t.Fatalf("journal still blocked after cleanup: %v", err)
	}
}
