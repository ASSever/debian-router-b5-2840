package network

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

var (
	ErrPPPoENoSavedPassword = errors.New("pppoe_no_saved_password")
	ErrPPPoERoutedIPv6      = errors.New("pppoe_requires_ipv6_profile_disabled")
)

// PPPoELeave selects the replacement profile for an explicit PPPoE disconnect.
type PPPoELeave struct {
	Mode     string           `json:"mode"`
	Revision *uint64          `json:"revision"`
	Static   *StaticWANConfig `json:"static,omitempty"`
}

func ValidatePPPoELeave(change PPPoELeave) error {
	if change.Revision == nil {
		return ErrPPPoETransaction
	}
	switch {
	case change.Mode == "dhcp" && change.Static == nil:
		return nil
	case change.Mode == "static" && change.Static != nil:
		return ValidateStaticWAN(*change.Static)
	default:
		return ErrPPPoETransaction
	}
}

func (m *PPPoEManager) optionsPath() string { return filepath.Join(m.activePath, "options") }

func loadPPPoEOptions(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 ||
		(info.Mode().Perm() != 0600 && runtime.GOOS != "windows") {
		return nil, errors.New("PPPoE credential file is unsafe")
	}
	data, err := readWANProfileFile(path)
	if err != nil {
		return nil, err
	}
	return data, ValidateRestoredPPPoEOptions(data)
}

func (m *PPPoEManager) withProfileChange(ctx context.Context, revision *uint64, apply func([]byte) error) error {
	if err := m.ensureDirs(); err != nil {
		return err
	}
	change := func() error {
		return withFileLock(wanLockPath(m.statePath), func() error {
			if err := requireStableNetwork(m.statePath); err != nil {
				if errors.Is(err, ErrStaticWANPending) {
					return ErrPPPoEPending
				}
				return err
			}
			journal, err := readTransactionJournal(m.statePath)
			if err != nil {
				return err
			}
			if revision != nil && *revision != roleRevision(journal) {
				return ErrDHCPWANRevision
			}
			if m.base != nil && !managementLinkReady() {
				return ErrDHCPWANControl
			}
			status, err := m.readWAN(roles.Active().WAN)
			if err != nil || status.LinkState != "carrier" {
				return ErrPPPoELinkDown
			}
			options, err := loadPPPoEOptions(m.optionsPath())
			if err != nil {
				return err
			}
			if m.base != nil {
				if err := m.validateSourceProfile(ctx, len(options) > 0); err != nil {
					return err
				}
			}
			return apply(options)
		})
	}
	if m.base != nil {
		return withInstalledNetworkLock(change)
	}
	return change()
}

func (m *PPPoEManager) validateSourceProfile(ctx context.Context, activePPPoE bool) error {
	input, err := m.base.readWANProfileInput(ctx)
	if err != nil {
		return err
	}
	if input.foreign || input.physical.NetworkFile != m.configPath {
		return ErrWANMode
	}
	if input.routedIPv6 {
		return ErrPPPoERoutedIPv6
	}
	if activePPPoE && input.protocol == "pppoe" ||
		!activePPPoE && m.base.supportsWANModeChange(input) {
		return nil
	}
	return ErrWANMode
}

func (m *PPPoEManager) Leave(ctx context.Context, change PPPoELeave) (PPPoETransaction, error) {
	if err := ValidatePPPoELeave(change); err != nil {
		return PPPoETransaction{}, err
	}
	target := staticWANRecord{DHCP: change.Mode == "dhcp", VerifyWANMode: true}
	content := renderBaseDHCP(roles.Active().WAN)
	if change.Static != nil {
		target.Config = *change.Static
		var err error
		content, err = RenderStaticWAN(target.Config)
		if err != nil {
			return PPPoETransaction{}, err
		}
	}
	var result PPPoETransaction
	err := m.withProfileChange(ctx, change.Revision, func(options []byte) error {
		if len(options) == 0 {
			return ErrPPPoENotConnected
		}
		if change.Static != nil {
			if err := m.base.checkWANLANOverlap([]string{target.Config.Address}); err != nil {
				return err
			}
		}
		var err error
		result, err = m.startTransaction(ctx, options, &target, func(directory string) error {
			if err := m.stopService(ctx); err != nil {
				return err
			}
			// Keep the original in the transaction until a terminal decision.
			if err := os.Rename(m.optionsPath(), filepath.Join(directory, "retired-options")); err != nil {
				return errors.New("stage PPPoE credentials for disconnect")
			}
			if err := syncTransactionDirectory(m.activePath); err != nil {
				return err
			}
			if err := syncTransactionDirectory(directory); err != nil {
				return err
			}
			return m.writeWANProfile(ctx, content)
		})
		return err
	})
	return result, err
}

func (m *PPPoEManager) stopService(ctx context.Context) error {
	if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "stop", pppoeService); err != nil {
		return errors.New("stop PPPoE service")
	}
	// pppd may exit nonzero after SIGTERM even when systemctl stop succeeds.
	_, _ = m.run(ctx, "/usr/bin/systemctl", "--system", "reset-failed", pppoeService)
	return nil
}

func (m *PPPoEManager) writeWANProfile(ctx context.Context, content []byte) error {
	_, exists, info, err := readStaticWANFile(m.configPath)
	if err != nil {
		return err
	}
	mode := os.FileMode(0644)
	if exists {
		mode = info.Mode().Perm()
	}
	if err := ensureRegularParent(m.configPath); err != nil {
		return err
	}
	if err := writeAtomicFile(m.configPath, content, mode); err != nil {
		return errors.New("write WAN profile")
	}
	return m.reloadWAN(ctx)
}

func (m *PPPoEManager) reloadWAN(ctx context.Context) error {
	if _, err := m.run(ctx, "/usr/bin/networkctl", "reload"); err != nil {
		return errors.New("reload WAN configuration")
	}
	if _, err := m.run(ctx, "/usr/bin/networkctl", "reconfigure", roles.Active().WAN); err != nil {
		return errors.New("reconfigure WAN")
	}
	return nil
}

func readPPPoEBackup(directory string) (pppoeBackup, error) {
	var backup pppoeBackup
	data, err := readWANProfileFile(filepath.Join(directory, "backup.json"))
	if err != nil || json.Unmarshal(data, &backup) != nil ||
		backup.OriginalMode&^uint32(0777) != 0 || !backup.OriginalExists && backup.OriginalMode != 0 ||
		backup.RestartService && !backup.RestoreOptions ||
		backup.Target != nil && (!backup.RestoreOptions || !backup.Target.VerifyWANMode ||
			!backup.Target.DHCP && ValidateStaticWAN(backup.Target.Config) != nil) {
		return pppoeBackup{}, ErrPPPoETransaction
	}
	return backup, nil
}

// CandidateReady reports readiness for the pending journal entry without
// changing the transaction. Confirm checks it again under the WAN lock.
func (m *PPPoEManager) CandidateReady(ctx context.Context, id string) bool {
	if !validStaticWANTransactionID(id) {
		return false
	}
	directory, err := m.transactionDirectory(id)
	if err != nil {
		return false
	}
	backup, err := readPPPoEBackup(directory)
	return err == nil && m.matchesCandidate(ctx, backup)
}

func (m *PPPoEManager) matchesCandidate(ctx context.Context, backup pppoeBackup) bool {
	if backup.Target != nil {
		return m.base != nil && m.base.wanModeMatches(ctx, *backup.Target)
	}
	if !m.HasActiveSession(ctx) {
		return false
	}
	if m.base == nil {
		return true
	}
	if err := m.validateSourceProfile(ctx, true); err != nil {
		return false
	}
	route, err := m.base.preferredWAN(ctx)
	if err != nil || route.Device != roles.WANPPP {
		return false
	}
	firewall, err := m.base.readFirewall()
	return err == nil && (firewall == nil || m.base.firewallReady(ctx))
}
