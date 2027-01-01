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
	ErrPPPoELineSize        = errors.New("invalid_pppoe_line_size")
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

func (m *PPPoEManager) withProfileChange(ctx context.Context, revision *uint64, reconnect bool, apply func([]byte, wanProfileInput) error) error {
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
			var input wanProfileInput
			if m.base != nil {
				input, err = m.base.readWANProfileInput(ctx)
				if err != nil {
					return err
				}
				if err := m.validateSourceProfile(input, len(options) > 0); err != nil && !(reconnect && err == ErrPPPoERoutedIPv6 && input.protocol == "pppoe" && len(options) > 0) {
					return err
				}
			}
			return apply(options, input)
		})
	}
	if m.base != nil {
		return withInstalledNetworkLock(change)
	}
	return change()
}

func (m *PPPoEManager) validateSourceProfile(input wanProfileInput, activePPPoE bool) error {
	if input.foreign || input.physical.NetworkFile != m.configPath && input.line == nil {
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

// Start a new session on the existing line override mechanism. Replacing
// the base file would change its group on rollback: the agent deliberately
// cannot chown a new inode to root. Keep older flat sessions editable.
func (m *PPPoEManager) sessionLine(input wanProfileInput, editing bool) (*wanLineProfile, error) {
	if input.line != nil {
		line := *input.line
		line.Protocol, line.Static = "pppoe", nil
		return &line, nil
	}
	if editing || m.base == nil {
		return nil, nil
	}
	if active, err := wanLineActive(m.configPath); err != nil || active {
		return nil, ErrWANMode
	}
	line, err := m.base.lineCandidate(input, WANLineConfig{})
	if err != nil {
		return nil, err
	}
	line.Protocol, line.Static = "pppoe", nil
	return &line, nil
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
	err := m.withProfileChange(ctx, change.Revision, false, func(options []byte, input wanProfileInput) error {
		if len(options) == 0 {
			return ErrPPPoENotConnected
		}
		if change.Static != nil {
			if err := m.base.checkWANLANOverlap([]string{target.Config.Address}); err != nil {
				return err
			}
		}
		line := input.line
		if line != nil {
			profile := *line
			profile.Protocol, profile.Static = change.Mode, change.Static
			line = &profile
		}
		var err error
		result, err = m.startTransaction(ctx, options, &target, line, func(directory string) error {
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
			if line != nil {
				return m.base.installWANLine(ctx, *line, 0644, m.base.canRemoveLineOverride(*line))
			}
			return m.writeWANProfile(ctx, content)
		})
		return err
	})
	return result, err
}

// ApplyLine changes the Ethernet carrier and pppd options under the same rollback.
func (m *PPPoEManager) ApplyLine(ctx context.Context, config WANLineConfig) (PPPoETransaction, error) {
	if err := ValidateWANLine(config); err != nil {
		return PPPoETransaction{}, err
	}
	var result PPPoETransaction
	err := m.withProfileChange(ctx, config.Revision, false, func(options []byte, input wanProfileInput) error {
		if len(options) == 0 || m.base == nil {
			return ErrWANMode
		}
		if config.Revision == nil {
			return ErrDHCPWANRevision
		}
		line, err := m.base.lineCandidate(input, config)
		if err != nil {
			return err
		}
		account, err := parsePPPoEOptions(options)
		if err != nil {
			return err
		}
		if err := m.setPPPoELink(&account, input, &line); err != nil {
			return err
		}
		result, err = m.startTransaction(ctx, options, nil, &line, func(_ string) error {
			if err := m.stopService(ctx); err != nil {
				return err
			}
			if err := m.base.installWANLine(ctx, line, 0644, false); err != nil {
				return err
			}
			return m.startSession(ctx, account)
		})
		return err
	})
	return result, err
}

func validPPPoESize(size, maximum int) bool {
	return size == 0 || size >= 1280 && size <= maximum
}

func (m *PPPoEManager) setPPPoELink(account *PPPoEConfig, input wanProfileInput, line *wanLineProfile) error {
	mtu := 1500
	account.carrier = input.transportDevice()
	if line != nil {
		account.carrier, mtu = line.interfaceName(), line.settings().MTU
	} else if m.base != nil {
		settings, err := interfaceSettings(account.carrier)
		if err != nil {
			return err
		}
		mtu = settings.MTU
	}
	maximum := min(1492, mtu-8)
	if maximum < 1280 || !validPPPoESize(account.MTU, maximum) || !validPPPoESize(account.MRU, maximum) {
		return ErrPPPoELineSize
	}
	if maximum < 1492 {
		if account.MTU == 0 {
			account.MTU = maximum
		}
		if account.MRU == 0 {
			account.MRU = maximum
		}
	}
	return nil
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
		backup.RestartService && !backup.RestoreOptions || backup.Line != nil && !backup.Line.valid() ||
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
	if backup.Line != nil && (m.base == nil || !m.base.wanLineMatches(ctx, *backup.Line)) {
		return false
	}
	if backup.Target != nil {
		return m.base != nil && m.base.wanModeMatches(ctx, *backup.Target)
	}
	if !m.HasActiveSession(ctx) {
		return false
	}
	if m.base == nil {
		return true
	}
	input, err := m.base.readWANProfileInput(ctx)
	if err != nil || m.validateSourceProfile(input, true) != nil {
		return false
	}
	options, err := loadPPPoEOptions(m.optionsPath())
	if err != nil {
		return false
	}
	account, err := parsePPPoEOptions(options)
	if err != nil || account.carrier != input.transportDevice() {
		return false
	}
	link, err := interfaceSettings(account.carrier)
	if err != nil {
		return false
	}
	maximum := min(1492, link.MTU-8)
	if account.MTU != 0 {
		maximum = min(maximum, account.MTU)
	}
	if input.pppoeMTU <= 0 || input.pppoeMTU > maximum {
		return false
	}
	route, err := m.base.preferredWAN(ctx)
	if err != nil || route.Device != roles.WANPPP {
		return false
	}
	firewall, err := m.base.readFirewall()
	return err == nil && (firewall == nil || m.base.firewallReady(ctx))
}
