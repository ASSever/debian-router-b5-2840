package network

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	staticWANConfigPath = "/etc/systemd/network/10-wan.network"
	staticWANStatePath  = "/var/lib/debian-router-agent/wan-static"
	staticWANUnitPrefix = "debian-router-wan-static-"
	staticWANDelay      = 120 * time.Second
)

var (
	ErrStaticWANLinkDown     = errors.New("WAN link is down")
	ErrStaticWANPending      = errors.New("a static WAN change is already pending")
	ErrStaticWANTransaction  = errors.New("static WAN transaction is unavailable")
	ErrStaticWANNotConfirmed = errors.New("static WAN configuration is not active")
)

// StaticWANTransaction is returned while an independent rollback is armed.
type StaticWANTransaction struct {
	ID        string    `json:"transaction_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type staticWANRecord struct {
	Provider       *WANProviderConfig `json:"dhcp_provider,omitempty"`
	DHCP           bool               `json:"dhcp,omitempty"`
	VerifyWANMode  bool               `json:"verify_wan_mode,omitempty"`
	FirewallExpiry *time.Time         `json:"firewall_expiry,omitempty"`
	FirewallRules  bool               `json:"firewall_rules,omitempty"`
	FirewallZones  bool               `json:"firewall_zones,omitempty"`
	Routing        bool               `json:"routing,omitempty"`
	DNS            bool               `json:"dns_change,omitempty"`
	Config         StaticWANConfig    `json:"config"`
	Line           *wanLineProfile    `json:"line,omitempty"`
	LAN            *LANConfig         `json:"lan,omitempty"`
	LANExpiry      *time.Time         `json:"lan_expiry,omitempty"`
}

type staticWANBackup struct {
	WANProvider       bool            `json:"wan_provider,omitempty"`
	Firewall          bool            `json:"firewall,omitempty"`
	FirewallRules     bool            `json:"firewall_rules,omitempty"`
	FirewallZones     bool            `json:"firewall_zones,omitempty"`
	Routing           bool            `json:"routing,omitempty"`
	DNS               bool            `json:"dns_change,omitempty"`
	OriginalExists    bool            `json:"original_exists"`
	OriginalMode      uint32          `json:"original_mode"`
	Line              *wanLineProfile `json:"line,omitempty"`
	LAN               *LANConfig      `json:"lan,omitempty"`
	LANAddressExisted *bool           `json:"lan_address_existed,omitempty"`
}

// StaticWANManager applies only to the assigned WAN port and keeps an exact rollback copy.
type StaticWANManager struct {
	configPath string
	statePath  string
	executable string
	now        func() time.Time
	run        commandRunner
	readStatus func(string) (ActiveNetworkStatus, error)
	traffic    trafficState
	vpnRefresh chan struct{}
}

type commandRunner func(context.Context, string, ...string) (string, error)

// NewStaticWANManager creates the production manager for the fixed B5 WAN port.
func NewStaticWANManager() (*StaticWANManager, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, errors.New("locate router-agent executable")
	}
	if resolved, resolveErr := filepath.EvalSymlinks(executable); resolveErr == nil {
		executable = resolved
	}
	return &StaticWANManager{
		configPath: staticWANConfigPath,
		statePath:  staticWANStatePath,
		executable: executable,
		now:        time.Now,
		run:        runCommand,
		readStatus: ReadActiveNetworkStatus,
		vpnRefresh: make(chan struct{}, 1),
	}, nil
}

func newStaticWANManagerForTest(configPath, statePath string, run commandRunner, readStatus func(string) (ActiveNetworkStatus, error)) *StaticWANManager {
	return &StaticWANManager{
		configPath: configPath,
		statePath:  statePath,
		executable: "/opt/debian-router-b5-2840/agent-current/router-agent",
		now:        time.Now,
		run:        run,
		readStatus: readStatus,
	}
}

// Apply writes the profile only after a rollback timer is confirmed active.
func (m *StaticWANManager) Apply(ctx context.Context, config StaticWANConfig) (StaticWANTransaction, error) {
	content, err := RenderStaticWAN(config)
	if err != nil {
		return StaticWANTransaction{}, err
	}
	return m.applyWANChange(func() (StaticWANTransaction, error) {
		if active, err := wanLineActive(m.configPath); err != nil || active {
			return StaticWANTransaction{}, ErrStaticWANPending
		}
		return m.startTransaction(ctx, staticWANRecord{Config: config}, m.configPath, func() error {
			if err := m.writeNetworkConfig(content, 0644); err != nil {
				return err
			}
			return m.reconfigureWAN(ctx)
		})
	})
}

func (m *StaticWANManager) applyWANChange(start func() (StaticWANTransaction, error)) (StaticWANTransaction, error) {
	status, err := m.readStatus(roles.Active().WAN)
	if err != nil || status.LinkState != "carrier" {
		return StaticWANTransaction{}, ErrStaticWANLinkDown
	}
	if err := m.ensureStateDirectory(); err != nil {
		return StaticWANTransaction{}, err
	}

	var transaction StaticWANTransaction
	err = withFileLock(wanLockPath(m.statePath), func() error {
		pending, err := m.hasPendingTransaction()
		if err != nil {
			return err
		}
		if pending {
			return ErrStaticWANPending
		}
		otherMode, err := pppoeModeBusy(filepath.Dir(m.statePath))
		if err != nil {
			return err
		}
		if otherMode {
			return ErrStaticWANPending
		}
		transaction, err = start()
		return err
	})
	if err != nil {
		return StaticWANTransaction{}, err
	}
	return transaction, nil
}

// Confirm disarms rollback only after networkd reports the requested settings.
func (m *StaticWANManager) Confirm(ctx context.Context, id string) error {
	return m.confirmNetworkChange(ctx, id, "")
}

func (m *StaticWANManager) ConfirmLAN(ctx context.Context, id, destination string) error {
	if destination == "" {
		return ErrStaticWANNotConfirmed
	}
	return m.confirmNetworkChange(ctx, id, destination)
}

func (m *StaticWANManager) confirmNetworkChange(ctx context.Context, id, destination string) error {
	if !validStaticWANTransactionID(id) {
		return ErrStaticWANTransaction
	}
	return withFileLock(wanLockPath(m.statePath), func() error {
		journal, err := matchingJournal(m.statePath, id, false)
		if err != nil {
			return err
		}
		if journal != nil {
			if journal.Stage == confirmed {
				return m.finishRollback(ctx, id, false)
			}
			if journal.Stage != pending || !m.now().Before(journal.Deadline) {
				return ErrStaticWANNotConfirmed
			}
		}
		directory, record, err := m.loadTransaction(id)
		if err != nil {
			return err
		}
		matches := false
		if record.Routing && record.FirewallExpiry != nil {
			matches = destination == "" && m.now().Before(*record.FirewallExpiry) && m.routingReady(ctx)
		} else if record.FirewallRules && record.FirewallExpiry != nil {
			exists, err := m.firewallTableExists(ctx)
			matches = destination == "" && m.now().Before(*record.FirewallExpiry) && err == nil && exists
		} else if record.FirewallExpiry != nil {
			matches = destination == "" && m.now().Before(*record.FirewallExpiry) && m.firewallReady(ctx) &&
				(record.FirewallZones || m.routingReady(ctx))
		} else if record.LAN != nil {
			matches = m.lanMatches(ctx, *record.LAN, destination)
		} else if destination == "" {
			matches = m.matchesWANChange(ctx, record)
		}
		if !matches || record.LANExpiry != nil && !m.now().Before(*record.LANExpiry) {
			return ErrStaticWANNotConfirmed
		}
		if journal != nil {
			if !m.now().Before(journal.Deadline) {
				return ErrStaticWANNotConfirmed
			}
			if err := journal.set(m.statePath, confirmed); err != nil {
				return err
			}
			return m.finishRollback(ctx, id, false)
		}
		if err := m.stopRollback(ctx, id, true); err != nil {
			return err
		}
		return m.removeTransaction(directory)
	})
}

// Rollback restores the original file and reconfigures only the WAN interface.
func (m *StaticWANManager) Rollback(ctx context.Context, id string) error {
	if !validStaticWANTransactionID(id) {
		return ErrStaticWANTransaction
	}
	return m.rollback(ctx, id, false, false)
}

// RollbackFromTimer is the root-only command used by the system-manager timer.
func (m *StaticWANManager) RollbackFromTimer(ctx context.Context, id string) error {
	if !validStaticWANTransactionID(id) {
		return ErrStaticWANTransaction
	}
	return m.rollback(ctx, id, true, true)
}

// RecoverPending restores an unconfirmed transaction after a reboot or agent restart.
func (m *StaticWANManager) RecoverPending(ctx context.Context) error {
	if err := m.ensureStateDirectory(); err != nil {
		return err
	}
	if err := recoverTransactionJournal(ctx, m.statePath, false, func(ctx context.Context, id string) error {
		return m.rollback(ctx, id, false, true)
	}); err != nil {
		return err
	}
	entries, err := os.ReadDir(m.statePath)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !validStaticWANTransactionID(entry.Name()) {
			continue
		}
		if err := m.rollback(ctx, entry.Name(), false, true); err != nil {
			if errors.Is(err, ErrStaticWANTransaction) {
				if _, statErr := os.Lstat(filepath.Join(m.statePath, entry.Name())); errors.Is(statErr, fs.ErrNotExist) {
					continue
				}
			}
			return fmt.Errorf("recover static WAN transaction %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func (m *StaticWANManager) matchesWANChange(ctx context.Context, record staticWANRecord) bool {
	if record.Line != nil {
		return m.lineMatches(ctx, *record.Line)
	}
	if record.VerifyWANMode {
		return m.wanModeMatches(ctx, record)
	}
	status, err := m.readStatus(roles.Active().WAN)
	return err == nil && staticStatusMatches(status, record.Config)
}

func (m *StaticWANManager) startTransaction(ctx context.Context, record staticWANRecord, originalPath string, apply func() error) (StaticWANTransaction, error) {
	if record.FirewallExpiry == nil && record.LAN == nil && !record.DNS {
		if c, err := m.readRouting(); err != nil || c.Backup != nil {
			return StaticWANTransaction{}, ErrRoutingResources
		}
	}
	id, err := newStaticWANTransactionID()
	if err != nil {
		return StaticWANTransaction{}, errors.New("create static WAN transaction")
	}
	expiresAt := m.now().Add(staticWANDelay)
	if record.FirewallExpiry != nil {
		record.FirewallExpiry = &expiresAt
	}
	if record.LAN != nil {
		expiresAt = m.now().Add(300 * time.Second)
		record.LANExpiry = &expiresAt
	}
	journal, err := beginTransactionJournal(m.statePath, id, record.kind(), expiresAt)
	if err != nil {
		return StaticWANTransaction{}, err
	}
	directory := filepath.Join(m.statePath, id)
	err = m.prepareSnapshot(directory, record, originalPath)
	if err == nil {
		err = m.startRollback(ctx, id, expiresAt.Sub(m.now()).Round(time.Second))
	}
	if err == nil {
		err = journal.set(m.statePath, applying)
	}
	if err == nil {
		err = apply()
	}
	if err == nil {
		err = journal.set(m.statePath, pending)
	}
	if err != nil {
		// If a journal update failed after rename, recovery uses the on-disk
		// decision. Do not clean up based on a possibly outdated memory copy.
		saved, readErr := matchingJournal(m.statePath, id, false)
		if readErr != nil || saved == nil {
			return StaticWANTransaction{}, errors.Join(err, readErr)
		}
		restoreErr := completeRollback(m.statePath, saved, func() error {
			return m.restoreOriginal(ctx, directory)
		}, func() error { return m.finishRollback(ctx, id, false) })
		return StaticWANTransaction{}, errors.Join(err, restoreErr)
	}
	return StaticWANTransaction{ID: id, ExpiresAt: expiresAt}, nil
}

func (m *StaticWANManager) prepareSnapshot(directory string, record staticWANRecord, originalPath string) error {
	if err := os.Mkdir(directory, 0700); err != nil {
		return errors.New("create static WAN transaction directory")
	}
	original, originalExists, originalMode, err := readStaticWANFile(originalPath)
	if err != nil {
		return err
	}
	if originalExists {
		if err := writeSecureFile(filepath.Join(directory, "original"), original, 0600); err != nil {
			return err
		}
	}
	originalPermissions := uint32(0)
	if originalExists {
		originalPermissions = uint32(originalMode.Mode().Perm())
	}
	backup := staticWANBackup{
		WANProvider:    record.Provider != nil,
		Firewall:       record.FirewallExpiry != nil,
		FirewallRules:  record.FirewallRules,
		FirewallZones:  record.FirewallZones,
		Routing:        record.Routing,
		DNS:            record.DNS,
		OriginalExists: originalExists,
		OriginalMode:   originalPermissions,
		Line:           record.Line,
		LAN:            record.LAN,
	}
	if record.FirewallZones || record.FirewallRules {
		content, exists, _, err := readStaticWANFile(m.appliedFirewallPath())
		if err != nil || !exists {
			return ErrFirewallUnavailable
		}
		if err := writeSecureFile(filepath.Join(directory, "firewall.previous"), content, 0600); err != nil {
			return err
		}
	}
	if record.LAN != nil && !originalExists {
		status, err := m.readStatus(roles.Active().LAN)
		if err != nil {
			return err
		}
		existed := slices.Contains(status.Addresses, record.LAN.Address)
		backup.LANAddressExisted = &existed
	}
	if err := writeJSONFile(filepath.Join(directory, "backup.json"), backup); err != nil {
		return err
	}
	if err := writeJSONFile(filepath.Join(directory, "transaction.json"), record); err != nil {
		return err
	}
	return syncTransactionSnapshot(m.statePath, directory)
}

func (m *StaticWANManager) finishRollback(ctx context.Context, id string, fromTimer bool) error {
	if !fromTimer {
		if err := m.stopRollback(ctx, id, false); err != nil {
			return err
		}
	}
	return m.removeTransaction(filepath.Join(m.statePath, id))
}

func (m *StaticWANManager) rollback(ctx context.Context, id string, fromTimer, allowConfirmed bool) error {
	return withFileLock(wanLockPath(m.statePath), func() error {
		journal, err := matchingJournal(m.statePath, id, false)
		if err != nil {
			return err
		}
		if journal != nil {
			if journal.Stage == confirmed && !allowConfirmed {
				return ErrStaticWANTransaction
			}
			return completeRollback(m.statePath, journal, func() error {
				directory, err := m.transactionDirectory(id)
				if err != nil {
					return err
				}
				return m.restoreOriginal(ctx, directory)
			}, func() error { return m.finishRollback(ctx, id, fromTimer) })
		}
		directory, err := m.transactionDirectory(id)
		if err != nil {
			return err
		}
		if err := m.restoreOriginal(ctx, directory); err != nil {
			return err
		}
		if !fromTimer {
			if err := m.stopRollback(ctx, id, false); err != nil {
				return err
			}
		}
		return m.removeTransaction(directory)
	})
}

func (m *StaticWANManager) restoreOriginal(ctx context.Context, directory string) error {
	backupData, err := os.ReadFile(filepath.Join(directory, "backup.json"))
	if err != nil {
		return errors.New("read static WAN rollback metadata")
	}
	var backup staticWANBackup
	if err := json.Unmarshal(backupData, &backup); err != nil || backup.OriginalMode&^uint32(0777) != 0 || (!backup.OriginalExists && backup.OriginalMode != 0) {
		return errors.New("decode static WAN rollback metadata")
	}
	if backup.Line != nil {
		if !backup.Line.valid() {
			return errors.New("invalid WAN line rollback metadata")
		}
		if err := m.restoreWANLine(ctx, directory, backup, *backup.Line); err != nil {
			return err
		}
		return m.syncWANForwarders(ctx)
	}
	if backup.LAN != nil {
		return m.restoreLAN(ctx, directory, backup)
	}
	if backup.DNS {
		return m.restoreDNS(ctx, directory, backup)
	}
	if backup.FirewallRules {
		return m.restoreFirewallRules(ctx, directory, backup)
	}
	if backup.Routing {
		return m.restoreRouting(ctx, directory, backup)
	}
	if backup.FirewallZones {
		return m.restoreFirewallZones(ctx, directory, backup)
	}
	if backup.Firewall {
		return m.restoreFirewall(ctx)
	}
	if backup.OriginalExists {
		original, exists, _, err := readStaticWANFile(filepath.Join(directory, "original"))
		if err != nil {
			return errors.New("read static WAN rollback copy")
		}
		if !exists {
			return errors.New("static WAN rollback copy is missing")
		}
		mode := os.FileMode(backup.OriginalMode)
		if err := m.writeNetworkConfig(original, mode); err != nil {
			return err
		}
	} else if err := removeRegularFile(m.configPath); err != nil {
		return err
	}
	if err := m.reconfigureWAN(ctx); err != nil {
		return err
	}
	if backup.WANProvider {
		return m.syncWANForwarders(ctx)
	}
	return nil
}

// Match the agent's StateDirectory ownership and mode. Otherwise systemd
// changes the shared directory and its contents when the timer fires.
func rollbackCommand(unit string, delay time.Duration, executable, operation, id string) []string {
	return []string{
		"--system", "--quiet", "--no-block", "--collect",
		"--unit=" + unit,
		"--on-active=" + fmt.Sprintf("%ds", int(delay/time.Second)),
		"--timer-property=AccuracySec=1s",
		"--property=Type=oneshot",
		"--property=User=root",
		"--property=Group=debian-router-agent",
		"--property=StateDirectory=debian-router-agent",
		"--property=StateDirectoryMode=0700",
		"--property=UMask=0077",
		"--property=ProtectSystem=strict",
		"--property=ProtectHome=yes",
		"--property=PrivateTmp=yes",
		"--property=NoNewPrivileges=yes",
		"--property=CapabilityBoundingSet=",
		"--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK",
		"--property=ReadWritePaths=/etc/systemd/network",
		"--", executable, operation, id,
	}
}

func (m *StaticWANManager) startRollback(ctx context.Context, id string, delay time.Duration) error {
	unit := staticWANUnitPrefix + id
	args := rollbackCommand(unit, delay, m.executable, "rollback", id)
	if _, err := m.run(ctx, "/usr/bin/systemd-run", args...); err != nil {
		return errors.New("arm independent static WAN rollback")
	}
	state, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=ActiveState", "--value", unit+".timer")
	if err != nil || strings.TrimSpace(state) != "active" {
		_, _ = m.run(ctx, "/usr/bin/systemctl", "--system", "stop", unit+".timer", unit+".service")
		return errors.New("static WAN rollback timer is not active")
	}
	return nil
}

func (m *StaticWANManager) stopRollback(ctx context.Context, id string, requireLoaded bool) error {
	unit := staticWANUnitPrefix + id
	state, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=LoadState", "--value", unit+".timer")
	if err != nil {
		return errors.New("inspect static WAN rollback timer")
	}
	if strings.TrimSpace(state) != "loaded" {
		if requireLoaded {
			return ErrStaticWANTransaction
		}
		return nil
	}
	if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "stop", unit+".timer"); err != nil {
		return errors.New("stop static WAN rollback timer")
	}
	state, err = m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=ActiveState", "--value", unit+".timer")
	if err != nil || strings.TrimSpace(state) == "active" || strings.TrimSpace(state) == "activating" {
		return errors.New("static WAN rollback timer is still active")
	}
	serviceLoad, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=LoadState", "--value", unit+".service")
	if err != nil {
		return errors.New("inspect static WAN rollback service")
	}
	if strings.TrimSpace(serviceLoad) != "loaded" {
		return nil
	}
	serviceState, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=ActiveState", "--value", unit+".service")
	if err != nil {
		return errors.New("inspect static WAN rollback service")
	}
	if strings.TrimSpace(serviceState) == "active" || strings.TrimSpace(serviceState) == "activating" {
		if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "stop", unit+".service"); err != nil {
			return errors.New("stop static WAN rollback service")
		}
		serviceState, err = m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=ActiveState", "--value", unit+".service")
		if err != nil || strings.TrimSpace(serviceState) == "active" || strings.TrimSpace(serviceState) == "activating" {
			return errors.New("static WAN rollback service is still active")
		}
	}
	return nil
}

func (m *StaticWANManager) reconfigureWAN(ctx context.Context) error {
	if _, err := m.run(ctx, "/usr/bin/networkctl", "reload"); err != nil {
		return errors.New("reload systemd-networkd configuration")
	}
	if _, err := m.run(ctx, "/usr/bin/networkctl", "reconfigure", roles.Active().WAN); err != nil {
		return errors.New("reconfigure the WAN interface")
	}
	return nil
}

func (m *StaticWANManager) writeNetworkConfig(content []byte, mode os.FileMode) error {
	if err := ensureRegularParent(m.configPath); err != nil {
		return err
	}
	if err := writeAtomicFile(m.configPath, content, mode); err != nil {
		return errors.New("write static WAN network configuration")
	}
	return nil
}

func (m *StaticWANManager) ensureStateDirectory() error {
	if err := os.MkdirAll(m.statePath, 0700); err != nil {
		return errors.New("prepare static WAN transaction storage")
	}
	info, err := os.Lstat(m.statePath)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("static WAN transaction storage is unsafe")
	}
	if err := os.Chmod(m.statePath, 0700); err != nil {
		return errors.New("secure static WAN transaction storage")
	}
	return nil
}

// WithStableBackupConfig excludes tentative network settings and their rollback.
func (m *StaticWANManager) WithStableBackupConfig(read func() error) error {
	return withFileLock(wanLockPath(m.statePath), func() error {
		if err := requireIdleTransactions(m.statePath); err != nil {
			return err
		}
		return read()
	})
}

func (m *StaticWANManager) hasPendingTransaction() (bool, error) {
	log, err := loadReservationLog(m.statePath)
	if err != nil || log.Pending != nil {
		return true, err
	}
	journal, err := readTransactionJournal(m.statePath)
	if err != nil || journal != nil && !journal.terminal() {
		return journal != nil, err
	}
	// A terminal role decision still owns the journal until the last guard
	// readback succeeds. Otherwise another writer could erase its retry path.
	if journal != nil && journal.Kind == "roles" {
		if _, err := os.Lstat(m.roleChangePath(journal.ID)); !errors.Is(err, fs.ErrNotExist) {
			return true, err
		}
	}
	entries, err := os.ReadDir(m.statePath)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if validStaticWANTransactionID(entry.Name()) {
			return true, nil
		}
	}
	return false, nil
}

func (m *StaticWANManager) loadTransaction(id string) (string, staticWANRecord, error) {
	directory, err := m.transactionDirectory(id)
	if err != nil {
		return "", staticWANRecord{}, err
	}
	data, err := os.ReadFile(filepath.Join(directory, "transaction.json"))
	if err != nil {
		return "", staticWANRecord{}, ErrStaticWANTransaction
	}
	var record staticWANRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return "", staticWANRecord{}, ErrStaticWANTransaction
	}
	switch {
	case record.FirewallExpiry != nil:
	case record.LAN != nil:
		if ValidateLAN(*record.LAN) != nil || record.LANExpiry == nil {
			return "", staticWANRecord{}, ErrStaticWANTransaction
		}
	case record.Line != nil:
		if !record.Line.valid() {
			return "", staticWANRecord{}, ErrStaticWANTransaction
		}
	case record.DHCP && record.VerifyWANMode:
		if record.Provider != nil && ValidateWANProvider(*record.Provider) != nil {
			return "", staticWANRecord{}, ErrStaticWANTransaction
		}
	case ValidateStaticWAN(record.Config) != nil:
		return "", staticWANRecord{}, ErrStaticWANTransaction
	}
	return directory, record, nil
}

func (m *StaticWANManager) transactionDirectory(id string) (string, error) {
	directory := filepath.Join(m.statePath, id)
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", ErrStaticWANTransaction
	}
	return directory, nil
}

func (m *StaticWANManager) removeTransaction(directory string) error {
	return removeTransactionSnapshot(directory, "original", "backup.json", "transaction.json", "firewall.previous")
}

func readStaticWANFile(path string) ([]byte, bool, fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false, nil, errors.New("WAN network file is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, nil, errors.New("read current WAN network file")
	}
	return data, true, info, nil
}

func writeSecureFile(path string, data []byte, mode os.FileMode) error {
	if err := writeAtomicFile(path, data, mode); err != nil {
		return errors.New("write static WAN rollback copy")
	}
	return nil
}

func writeJSONFile(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writeSecureFile(path, data, 0600)
}

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	return writeAtomicGroup(path, data, mode, -1)
}

// The linked executor also runs from a recovery unit with a different
// primary group. Publish with the verified group already on the inode.
func writeAtomicGroup(path string, data []byte, mode os.FileMode, group int) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".router-wan-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := inheritJournalGroup(temporary, path); err != nil {
		_ = temporary.Close()
		return err
	}
	if group >= 0 && group != os.Getegid() {
		if err = temporary.Chown(-1, group); err != nil {
			_ = temporary.Close()
			return err
		}
	}
	if err := temporary.Chmod(mode.Perm()); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	return syncTransactionDirectory(directory)
}

func removeRegularFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refuse to remove unsafe static WAN transaction file")
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncTransactionDirectory(filepath.Dir(path))
}

func ensureRegularParent(path string) error {
	parent := filepath.Dir(path)
	info, err := os.Stat(parent)
	if err != nil || !info.IsDir() {
		return errors.New("WAN network configuration directory is unavailable")
	}
	return nil
}

func staticStatusMatches(status ActiveNetworkStatus, config StaticWANConfig) bool {
	if status.LinkState != "carrier" || status.Gateway != config.Gateway || len(status.Addresses) != 1 ||
		status.Addresses[0] != config.Address || len(status.DNS) != len(config.DNS) {
		return false
	}
	dns := append([]string(nil), config.DNS...)
	sort.Strings(dns)
	statusDNS := append([]string(nil), status.DNS...)
	sort.Strings(statusDNS)
	for index := range dns {
		if dns[index] != statusDNS[index] {
			return false
		}
	}
	return true
}

func newStaticWANTransactionID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes[:]), nil
}

func validStaticWANTransactionID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}

func runCommand(ctx context.Context, path string, arguments ...string) (string, error) {
	command := exec.CommandContext(ctx, path, arguments...)
	output, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s failed", filepath.Base(path))
	}
	return strings.TrimSpace(string(output)), nil
}
