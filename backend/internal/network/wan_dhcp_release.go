package network

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"
)

const (
	dhcpRestoreTimer = "debian-router-dhcp-restore-"
	dhcpRecoverTimer = "debian-router-dhcp-recover-"
)

type dhcpReleaseRecord struct {
	ID      string
	Device  string
	Profile string
}

func (m *StaticWANManager) dhcpReleasePath() string {
	return filepath.Join(filepath.Dir(m.statePath), "dhcp-release.json")
}

func (m *StaticWANManager) releaseDHCP(ctx context.Context, profile WanProfile, status networkctlStatus) (StaticWANTransaction, error) {
	if !status.administrativelyUp() || profile.State != "leased" {
		return StaticWANTransaction{}, ErrDHCPWANMode
	}
	id, err := newStaticWANTransactionID()
	if err != nil {
		return StaticWANTransaction{}, err
	}
	record := dhcpReleaseRecord{id, profile.EffectiveDevice, status.NetworkFile}
	deadline := m.now().Add(dhcpReleaseWindow).UTC().Truncate(time.Second).Add(time.Second)
	j, err := beginTransactionJournal(m.statePath, id, dhcpReleaseKind, deadline)
	if err != nil {
		return StaticWANTransaction{}, err
	}
	if err := writeJSONFile(m.dhcpReleasePath(), record); err != nil {
		return StaticWANTransaction{}, errors.Join(err, j.set(m.statePath, rolledBack), removeRegularFile(m.dhcpReleasePath()))
	}
	if err := m.scheduleDHCPRestore(ctx, id, dhcpRestoreTimer, "--on-calendar="+deadline.Format("2006-01-02 15:04:05 UTC")); err != nil {
		return StaticWANTransaction{}, errors.Join(err, j.set(m.statePath, rolledBack), removeRegularFile(m.dhcpReleasePath()))
	}
	if err := j.set(m.statePath, applying); err != nil {
		return StaticWANTransaction{}, err
	}
	if _, err := m.runNetAdmin(ctx, "/usr/bin/networkctl", "down", record.Device); err != nil {
		return StaticWANTransaction{}, err
	}
	readback, err := readWANNetwork(ctx, record.Device)
	if err != nil || readback.administrativelyUp() {
		return StaticWANTransaction{}, ErrDHCPWANReadback
	}
	if err := j.set(m.statePath, pending); err != nil {
		return StaticWANTransaction{}, err
	}
	return StaticWANTransaction{ID: id, ExpiresAt: deadline}, nil
}

func (m *StaticWANManager) scheduleDHCPRestore(ctx context.Context, id, prefix, schedule string) error {
	unit := prefix + id
	_, err := m.run(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--unit="+unit,
		schedule, "--timer-property=AccuracySec=1s",
		"--property=Type=oneshot", "--property=TimeoutStartSec=45s",
		// Match the agent's journal group before creating the replacement inode.
		// The recovery worker cannot chown it with an empty capability set.
		"--property=Group=debian-router-agent", "--property=UMask=0077",
		"--property=After=systemd-networkd.service", "--property=ProtectHome=yes",
		"--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict",
		"--property=CapabilityBoundingSet=", "--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK",
		"--property=ReadWritePaths="+filepath.Dir(m.statePath),
		"--property=Restart=on-failure", "--property=RestartSec=5s", "--",
		m.executable, "restore-dhcp-wan", id)
	if err != nil {
		return err
	}
	active, err := m.dhcpUnitActive(ctx, unit+".timer")
	if err != nil || !active {
		return errors.New("DHCP recovery timer is not active")
	}
	return nil
}

func (m *StaticWANManager) dhcpUnitActive(ctx context.Context, unit string) (bool, error) {
	state, err := m.run(ctx, "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", unit)
	switch strings.TrimSpace(state) {
	case "active", "activating", "reloading":
		return true, err
	case "inactive", "failed", "deactivating":
		return false, err
	}
	return false, err
}

func (m *StaticWANManager) RestoreDHCPWAN(ctx context.Context, id string) error {
	if !validStaticWANTransactionID(id) {
		return ErrStaticWANTransaction
	}
	return m.withDHCPMutation(func() error {
		j, err := readTransactionJournal(m.statePath)
		if err != nil || j == nil || j.Kind != dhcpReleaseKind || j.ID != id || j.terminal() {
			return err
		}
		return completeRollback(m.statePath, j, func() error {
			return m.restoreDHCPLink(ctx, id)
		}, func() error {
			return removeRegularFile(m.dhcpReleasePath())
		})
	})
}

func (m *StaticWANManager) restoreDHCPLink(ctx context.Context, id string) error {
	data, err := readWANProfileFile(m.dhcpReleasePath())
	var record dhcpReleaseRecord
	if err != nil || json.Unmarshal(data, &record) != nil || record.ID != id {
		return ErrStaticWANTransaction
	}
	profile, status, err := m.dhcpWAN(ctx)
	if err != nil || profile.EffectiveDevice != record.Device || status.NetworkFile != record.Profile {
		return errors.Join(ErrDHCPWANMode, err)
	}
	if err := m.enableDHCPLink(ctx, record.Device); err != nil {
		return err
	}
	profile, status, err = m.dhcpWAN(ctx)
	if err != nil || profile.EffectiveDevice != record.Device || !status.administrativelyUp() {
		return errors.Join(ErrDHCPWANReadback, err)
	}
	return nil
}

// RecoverDHCPWAN re-arms recovery if reboot removed a transient timer.
func (m *StaticWANManager) RecoverDHCPWAN(ctx context.Context) error {
	return withFileLock(wanLockPath(m.statePath), func() error {
		j, err := readTransactionJournal(m.statePath)
		if err != nil || j == nil || j.Kind != dhcpReleaseKind {
			return err
		}
		if j.terminal() {
			return removeRegularFile(m.dhcpReleasePath())
		}
		for _, unit := range []string{
			dhcpRestoreTimer + j.ID + ".timer", dhcpRestoreTimer + j.ID + ".service",
			dhcpRecoverTimer + j.ID + ".timer", dhcpRecoverTimer + j.ID + ".service",
		} {
			if active, _ := m.dhcpUnitActive(ctx, unit); active {
				return nil
			}
		}
		return m.scheduleDHCPRestore(ctx, j.ID, dhcpRecoverTimer, "--on-active=1s")
	})
}
