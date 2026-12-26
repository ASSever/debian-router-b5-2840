package network

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// ManagementRoles is also read before networkd starts, when there is no
// agent socket. Never infer that a port is trusted from a provisional profile.
type ManagementRoles struct {
	roles.Resolver
	Restricted bool `json:"restricted"`
	Restoring  bool `json:"-"`
}

func (m *StaticWANManager) ManagementRoles(active roles.Resolver) (ManagementRoles, error) {
	result := ManagementRoles{Resolver: active, Restricted: true}
	j, err := readTransactionJournal(m.statePath)
	if err != nil {
		return result, err
	}
	// nft iifname can protect a known device before it reappears. Neither a
	// missing port nor a link loss may prevent restoring a durable assignment.
	result.Restoring = j != nil && j.Kind == "roles" && j.Stage != confirmed
	if j != nil && j.Kind == "roles" && j.Stage == confirmed {
		if _, err := os.Lstat(m.roleChangePath(j.ID)); err == nil {
			record, err := m.readRoleChange(j.ID)
			if err != nil || record.Plan.Candidate != active || record.Plan.Revision != j.BaseRevision {
				return result, errors.Join(err, ErrRoleReadback)
			}
			result.Restoring = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return result, err
		}
	}
	if j != nil && j.Kind == "roles" && !j.terminal() {
		record, err := m.readRoleChange(j.ID)
		if err != nil {
			return result, err
		}
		plan := record.Plan
		if (active != plan.Current && active != plan.Candidate) ||
			plan.Current.Management != plan.Candidate.Management ||
			plan.Current.WAN != plan.Candidate.LAN || plan.Current.LAN != plan.Candidate.WAN ||
			plan.Revision != j.BaseRevision {
			return result, ErrRoleReadback
		}
		return result, nil
	}
	held, err := m.roleLANHold()
	if err != nil || (held != "" && held != active.LAN) {
		return result, errors.Join(err, ErrRoleReadback)
	}
	result.Restricted = held != ""
	return result, nil
}

// Invoke the same checked, atomic nft writer as the boot gate. Workers and the
// agent have no network capabilities of their own. The child takes only the
// management lock and reads the journal without trying to reacquire wan.lock.
func (m *StaticWANManager) managementGuard(ctx context.Context, action string) error {
	snapshot := roles.InstalledSnapshot(m.executable)
	if snapshot == "" {
		return ErrRoleExternalProfile
	}
	_, err := m.runNetAdminWithProperties(ctx, []string{"--property=ReadWritePaths=/run/lock"},
		"/usr/bin/python3", "-I", filepath.Join(filepath.Dir(snapshot), "management_guard.py"), action)
	if err != nil {
		return errors.Join(ErrRoleManagement, err)
	}
	return nil
}

// The journal decision must be durable before LAN can be trusted again.
// If the last readback fails, keep the record so a retry can finish cleanup.
func (m *StaticWANManager) finishRoleChange(ctx context.Context, j *transactionJournal, stage transactionStage) error {
	if j.Stage != stage {
		if err := j.set(m.statePath, stage); err != nil {
			return err
		}
	}
	if err := m.managementGuard(ctx, "apply"); err != nil {
		return err
	}
	return removeRegularFile(m.roleChangePath(j.ID))
}
