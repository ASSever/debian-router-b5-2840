package network

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const roleLANHoldTable = "debian_router_role_lan_hold"

func (m *StaticWANManager) roleLANHoldPath() string {
	return filepath.Join(filepath.Dir(m.statePath), "role-lan-hold")
}

func (m *StaticWANManager) roleLANHold() (string, error) {
	data, exists, _, err := readStaticWANFile(m.roleLANHoldPath())
	if err != nil || !exists {
		return "", err
	}
	name := strings.TrimSpace(string(data))
	if !roles.ValidInterfaceName(name) {
		return "", ErrRoleReadback
	}
	return name, nil
}

func (m *StaticWANManager) RoleLANHeld() (bool, error) {
	name, err := m.roleLANHold()
	return name != "", err
}

func (m *StaticWANManager) holdRoleLAN(ctx context.Context, name string) error {
	if !roles.ValidInterfaceName(name) {
		return ErrRoleReadback
	}
	if err := writeAtomicFile(m.roleLANHoldPath(), []byte(name+"\n"), 0600); err != nil {
		return err
	}
	return m.restoreRoleLANGuard(ctx, name)
}

func (m *StaticWANManager) restoreRoleLANGuard(ctx context.Context, name string) error {
	if _, err := os.Stat(filepath.Join(sysfsInterfacesDirectory, name)); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	rules := fmt.Appendf(nil, `destroy table netdev %s
table netdev %s {
 chain incoming {
  type filter hook ingress device "%s" priority -500; policy drop;
 }
 chain outgoing {
  type filter hook egress device "%s" priority -500; policy drop;
 }
}
`, roleLANHoldTable, roleLANHoldTable, name, name)
	path := m.roleLANHoldPath() + ".nft"
	if err := writeAtomicFile(path, rules, 0600); err != nil {
		return err
	}
	return m.lanNetAdmin(ctx, "/usr/sbin/nft", "-f", path)
}

func (m *StaticWANManager) RecoverRoleLANHold(ctx context.Context) error {
	name, err := m.roleLANHold()
	if err != nil || name == "" {
		return err
	}
	if name != roles.Active().LAN {
		return nil
	}
	return m.restoreRoleLANGuard(ctx, name)
}

func (m *StaticWANManager) ResumeRoleLAN(ctx context.Context) error {
	return withFileLock(wanLockPath(m.statePath), func() error {
		if restoredNetworkHeld(filepath.Dir(m.statePath)) {
			return ErrStaticWANPending
		}
		if err := requireIdleTransactions(m.statePath); err != nil {
			return err
		}
		name, err := m.roleLANHold()
		if err != nil || name == "" {
			return err
		}
		carrier := readCarrier(filepath.Join(sysfsInterfacesDirectory, name, "carrier"))
		if name != roles.Active().LAN || carrier == nil || *carrier {
			return ErrRoleCables
		}
		lan, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		if err := m.lanNetAdmin(ctx, "/usr/sbin/nft", "destroy", "table", "netdev", roleLANHoldTable); err != nil {
			return err
		}
		if err := removeRegularFile(m.roleLANHoldPath()); err != nil {
			return errors.Join(err, m.restoreRoleLANGuard(ctx, name))
		}
		if err := m.syncLAN(ctx, lan, false); err != nil {
			return errors.Join(err, m.holdRoleLAN(ctx, name))
		}
		if err := m.managementGuard(ctx, "apply"); err != nil {
			return errors.Join(err, m.holdRoleLAN(ctx, name), m.managementGuard(ctx, "apply"))
		}
		return removeRegularFile(m.roleLANHoldPath() + ".nft")
	})
}
