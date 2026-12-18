package network

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	pppoeStatePath  = "/var/lib/debian-router-agent/wan-pppoe"
	pppoeActivePath = "/var/lib/debian-router-agent/pppoe-active"
	pppoeService    = "debian-router-pppoe.service"
	pppoeUnitPrefix = "debian-router-wan-pppoe-"
	pppoeDelay      = 120 * time.Second
)

var (
	ErrPPPoEUsername     = errors.New("invalid PPPoE username")
	ErrPPPoEPassword     = errors.New("invalid PPPoE password")
	ErrPPPoEPending      = errors.New("a WAN change is already pending")
	ErrPPPoETransaction  = errors.New("PPPoE transaction is unavailable")
	ErrPPPoENotConnected = errors.New("PPPoE session is not connected")
	ErrPPPoELinkDown     = errors.New("WAN link is down")
)

type PPPoEConfig struct {
	Username     string  `json:"username"`
	Password     string  `json:"password,omitempty"`
	KeepPassword bool    `json:"keep_password,omitempty"`
	Revision     *uint64 `json:"revision,omitempty"`
	MTU          int     `json:"mtu,omitempty"`
	MRU          int     `json:"mru,omitempty"`
	carrier      string
}

type PPPoETransaction struct {
	ID        string    `json:"transaction_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type PPPoEStatus struct {
	Configured  bool   `json:"configured"`
	State       string `json:"state"`
	Interface   string `json:"interface"`
	Address     string `json:"address,omitempty"`
	PeerAddress string `json:"peer_address,omitempty"`
	MTU         int    `json:"mtu,omitempty"`
	MRU         int    `json:"mru,omitempty"`
}

type PPPoEManager struct {
	base       *StaticWANManager
	configPath string
	statePath  string
	activePath string
	executable string
	now        func() time.Time
	run        commandRunner
	readWAN    func(string) (ActiveNetworkStatus, error)
	readPPP    func() (string, string, error)
}

// ValidatePPPoEConfig rejects control characters and limits input before it reaches pppd.
func ValidatePPPoEConfig(config PPPoEConfig) error {
	if !validPPPoEWord(config.Username) {
		return ErrPPPoEUsername
	}
	if config.KeepPassword && (config.Password != "" || config.Revision == nil) ||
		!config.KeepPassword && !validPPPoEWord(config.Password) {
		return ErrPPPoEPassword
	}
	if !validPPPoESize(config.MTU, 1492) || !validPPPoESize(config.MRU, 1492) {
		return ErrPPPoELineSize
	}
	return nil
}

func validPPPoEWord(value string) bool {
	if len(value) == 0 || len(value) > 256 {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func NewPPPoEManager() (*PPPoEManager, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, errors.New("locate router-agent executable")
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	base, err := NewStaticWANManager()
	if err != nil {
		return nil, err
	}
	return &PPPoEManager{base: base, configPath: staticWANConfigPath, statePath: pppoeStatePath,
		activePath: pppoeActivePath, executable: executable, now: time.Now,
		run: runCommand, readWAN: ReadActiveNetworkStatus, readPPP: readPPPoEInterface}, nil
}

func newPPPoEManagerForTest(configPath, statePath, activePath string, run commandRunner,
	readWAN func(string) (ActiveNetworkStatus, error), readPPP func() (string, string, error)) *PPPoEManager {
	return &PPPoEManager{configPath: configPath, statePath: statePath, activePath: activePath,
		executable: "/opt/debian-router-b5-2840/agent-current/router-agent", now: time.Now,
		run: run, readWAN: readWAN, readPPP: readPPP}
}

func wanLockPath(statePath string) string { return filepath.Join(filepath.Dir(statePath), "wan.lock") }

func pppoeModeBusy(parent string) (bool, error) {
	active := filepath.Join(parent, "pppoe-active", "options")
	if _, err := os.Lstat(active); err == nil {
		return true, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	entries, err := os.ReadDir(filepath.Join(parent, "wan-pppoe"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if entry.IsDir() && validStaticWANTransactionID(entry.Name()) {
			return true, nil
		}
	}
	return false, nil
}

func (m *PPPoEManager) Apply(ctx context.Context, config PPPoEConfig) (PPPoETransaction, error) {
	if err := ValidatePPPoEConfig(config); err != nil {
		return PPPoETransaction{}, err
	}
	var transaction PPPoETransaction
	err := m.withProfileChange(ctx, config.Revision, false, func(oldOptions []byte, input wanProfileInput) error {
		if len(oldOptions) > 0 && config.Revision == nil {
			return ErrDHCPWANRevision
		}
		if config.KeepPassword {
			if len(oldOptions) == 0 {
				return ErrPPPoENoSavedPassword
			}
			previous, err := parsePPPoEOptions(oldOptions)
			if err != nil {
				return err
			}
			config.Password = previous.Password
			config.KeepPassword = false
		}
		line := input.line
		if line != nil {
			profile := *line
			profile.Protocol, profile.Static = "pppoe", nil
			line = &profile
		}
		if err := m.setPPPoELink(&config, input, line); err != nil {
			return err
		}
		var err error
		transaction, err = m.startTransaction(ctx, oldOptions, nil, line, func(_ string) error {
			return m.applyProfile(ctx, config, line, len(oldOptions) > 0)
		})
		return err
	})
	return transaction, err
}

func (m *PPPoEManager) startTransaction(ctx context.Context, oldOptions []byte, target *staticWANRecord, line *wanLineProfile, apply func(string) error) (PPPoETransaction, error) {
	if c, err := (&StaticWANManager{statePath: m.statePath}).readRouting(); err != nil || c.Backup != nil {
		return PPPoETransaction{}, ErrRoutingResources
	}
	id, err := newStaticWANTransactionID()
	if err != nil {
		return PPPoETransaction{}, errors.New("create PPPoE transaction")
	}
	deadline := m.now().Add(pppoeDelay)
	journal, err := beginTransactionJournal(m.statePath, id, "pppoe", deadline)
	if err != nil {
		return PPPoETransaction{}, err
	}
	directory := filepath.Join(m.statePath, id)
	err = m.prepareSnapshot(ctx, directory, oldOptions, target, line)
	if err == nil {
		err = m.startRollback(ctx, id)
	}
	if err == nil {
		err = journal.set(m.statePath, applying)
	}
	if err == nil {
		err = apply(directory)
	}
	if err == nil {
		err = journal.set(m.statePath, pending)
	}
	if err != nil {
		saved, readErr := matchingJournal(m.statePath, id, true)
		if readErr != nil || saved == nil {
			return PPPoETransaction{}, errors.Join(err, readErr)
		}
		restoreErr := completeRollback(m.statePath, saved, func() error {
			return m.restore(ctx, directory)
		}, func() error { return m.finishRollback(ctx, id, false) })
		return PPPoETransaction{}, errors.Join(err, restoreErr)
	}
	return PPPoETransaction{ID: id, ExpiresAt: deadline}, nil
}

type pppoeBackup struct {
	staticWANBackup
	RestoreOptions bool             `json:"restore_options,omitempty"`
	RestartService bool             `json:"restart_service,omitempty"`
	Target         *staticWANRecord `json:"target,omitempty"`
}

func (m *PPPoEManager) prepareSnapshot(ctx context.Context, directory string, options []byte, target *staticWANRecord, line *wanLineProfile) error {
	if err := os.Mkdir(directory, 0700); err != nil {
		return errors.New("create PPPoE transaction directory")
	}
	path := m.configPath
	if line != nil {
		path = wanLinePath(path)
	}
	original, exists, mode, err := readStaticWANFile(path)
	if err != nil {
		return err
	}
	if exists {
		if err := writeSecureFile(filepath.Join(directory, "original"), original, 0600); err != nil {
			return err
		}
	}
	backup := pppoeBackup{staticWANBackup: staticWANBackup{OriginalExists: exists, Line: line}, Target: target}
	if exists {
		backup.OriginalMode = uint32(mode.Mode().Perm())
	}
	if len(options) > 0 {
		if err := writeSecureFile(filepath.Join(directory, "previous-options"), options, 0600); err != nil {
			return errors.New("snapshot PPPoE credentials")
		}
		state, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=ActiveState", "--value", pppoeService)
		if err != nil {
			return errors.New("read PPPoE service state")
		}
		state = strings.TrimSpace(state)
		backup.RestoreOptions = true
		backup.RestartService = state == "active" || state == "activating"
	}
	if err := writeJSONFile(filepath.Join(directory, "backup.json"), backup); err != nil {
		return err
	}
	return syncTransactionSnapshot(m.statePath, directory)
}

func (m *PPPoEManager) applyProfile(ctx context.Context, config PPPoEConfig, line *wanLineProfile, editing bool) error {
	if editing {
		if err := m.stopService(ctx); err != nil {
			return err
		}
	}
	if line != nil && !editing {
		if err := m.base.installWANLine(ctx, *line, 0644, false); err != nil {
			return err
		}
	} else if !editing {
		if err := m.writeWANProfile(ctx, renderPPPoEPhysicalProfile(roles.Active().WAN)); err != nil {
			return err
		}
	}
	return m.startSession(ctx, config)
}

func (m *PPPoEManager) startSession(ctx context.Context, config PPPoEConfig) error {
	// Any displaced credentials remain in the root-only rollback snapshot.
	if err := writeSecureFile(m.optionsPath(), []byte(renderPPPoEOptions(config)), 0600); err != nil {
		return errors.New("write PPPoE credentials")
	}
	if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "start", pppoeService); err != nil {
		return errors.New("start PPPoE connection")
	}
	return nil
}

func renderPPPoEPhysicalProfile(device string) []byte {
	return []byte("[Match]\nName=" + device + "\n\n[Network]\nDHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\n")
}

func renderPPPoEOptions(config PPPoEConfig) string {
	device := config.carrier
	if device == "" {
		device = roles.Active().WAN
	}
	parameters := ""
	if config.MTU != 0 {
		parameters += fmt.Sprintf("mtu %d\n", config.MTU)
	}
	if config.MRU != 0 {
		parameters += fmt.Sprintf("mru %d\n", config.MRU)
	}
	return "plugin pppoe.so\nnic-" + device + "\nifname " + roles.WANPPP + "\nnoauth\nnoipdefault\n" +
		"defaultroute\ndefaultroute-metric 1000\nusepeerdns\nhide-password\n" +
		"persist\nmaxfail 0\nholdoff 5\n" + parameters + "user " + quotePPPoEWord(config.Username) +
		"\npassword " + quotePPPoEWord(config.Password) + "\n"
}

func quotePPPoEWord(value string) string {
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(value) + "\""
}

// ValidateRestoredPPPoEOptions accepts only the template generated by the router.
func ValidateRestoredPPPoEOptions(data []byte) error {
	_, err := parsePPPoEOptions(data)
	return err
}

func parsePPPoEOptions(data []byte) (PPPoEConfig, error) {
	lines := strings.Split(string(data), "\n")
	if len(lines) < 3 {
		return PPPoEConfig{}, ErrPPPoEUsername
	}
	user, userOK := strings.CutPrefix(lines[len(lines)-3], "user ")
	pass, passOK := strings.CutPrefix(lines[len(lines)-2], "password ")
	username, userErr := strconv.Unquote(user)
	password, passErr := strconv.Unquote(pass)
	cfg := PPPoEConfig{Username: username, Password: password}
	if cfg.carrier, _ = strings.CutPrefix(lines[1], "nic-"); cfg.carrier != roles.Active().WAN && cfg.carrier != roles.WANVLAN {
		return PPPoEConfig{}, ErrPPPoEUsername
	}
	for _, line := range lines[:len(lines)-3] {
		if value, ok := strings.CutPrefix(line, "mtu "); ok {
			cfg.MTU, _ = strconv.Atoi(value)
		}
		if value, ok := strings.CutPrefix(line, "mru "); ok {
			cfg.MRU, _ = strconv.Atoi(value)
		}
	}
	if !userOK || !passOK || userErr != nil || passErr != nil ||
		ValidatePPPoEConfig(cfg) != nil || renderPPPoEOptions(cfg) != string(data) {
		return PPPoEConfig{}, ErrPPPoEUsername
	}
	return cfg, nil
}

func (m *PPPoEManager) Confirm(ctx context.Context, id string) error {
	if !validStaticWANTransactionID(id) {
		return ErrPPPoETransaction
	}
	return withFileLock(wanLockPath(m.statePath), func() error {
		journal, err := matchingJournal(m.statePath, id, true)
		if err != nil {
			return err
		}
		if journal != nil {
			if journal.Stage == confirmed {
				return m.finishRollback(ctx, id, false)
			}
			if journal.Stage != pending || !m.now().Before(journal.Deadline) {
				return ErrPPPoETransaction
			}
		}
		directory, err := m.transactionDirectory(id)
		if err != nil {
			return err
		}
		backup, err := readPPPoEBackup(directory)
		if err != nil {
			return err
		}
		if !m.matchesCandidate(ctx, backup) {
			return ErrPPPoENotConnected
		}
		if journal != nil {
			if !m.now().Before(journal.Deadline) {
				return ErrPPPoETransaction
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

func (m *PPPoEManager) HasActiveSession(ctx context.Context) bool {
	address, _, err := m.readPPP()
	if err != nil || address == "" {
		return false
	}
	service, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", pppoeService)
	return err == nil && strings.TrimSpace(service) == "active"
}

func (m *PPPoEManager) Rollback(ctx context.Context, id string) error {
	return m.rollback(ctx, id, false, false)
}

func (m *PPPoEManager) RollbackFromTimer(ctx context.Context, id string) error {
	return m.rollback(ctx, id, true, true)
}

func (m *PPPoEManager) finishRollback(ctx context.Context, id string, fromTimer bool) error {
	if !fromTimer {
		if err := m.stopRollback(ctx, id, false); err != nil {
			return err
		}
	}
	return m.removeTransaction(filepath.Join(m.statePath, id))
}

func (m *PPPoEManager) rollback(ctx context.Context, id string, fromTimer, allowConfirmed bool) error {
	if !validStaticWANTransactionID(id) {
		return ErrPPPoETransaction
	}
	return withFileLock(wanLockPath(m.statePath), func() error {
		journal, err := matchingJournal(m.statePath, id, true)
		if err != nil {
			return err
		}
		if journal != nil {
			if journal.Stage == confirmed && !allowConfirmed {
				return ErrPPPoETransaction
			}
			return completeRollback(m.statePath, journal, func() error {
				directory, err := m.transactionDirectory(id)
				if err != nil {
					return err
				}
				return m.restore(ctx, directory)
			}, func() error { return m.finishRollback(ctx, id, fromTimer) })
		}
		directory, err := m.transactionDirectory(id)
		if err != nil {
			return err
		}
		if err := m.restore(ctx, directory); err != nil {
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

func (m *PPPoEManager) restore(ctx context.Context, directory string) error {
	backup, err := readPPPoEBackup(directory)
	if err != nil {
		return err
	}
	var options []byte
	if backup.RestoreOptions {
		options, err = loadPPPoEOptions(filepath.Join(directory, "previous-options"))
		if err != nil || len(options) == 0 {
			return errors.New("invalid PPPoE rollback credentials")
		}
	}
	if err := m.stopService(ctx); err != nil {
		return err
	}
	if backup.Line != nil {
		if m.base == nil {
			return ErrPPPoETransaction
		}
		if err := m.base.restoreWANLine(ctx, directory, backup.staticWANBackup, *backup.Line); err != nil {
			return err
		}
	} else if backup.OriginalExists {
		original, exists, _, err := readStaticWANFile(filepath.Join(directory, "original"))
		if err != nil || !exists {
			return errors.New("read PPPoE rollback copy")
		}
		if err := writeAtomicFile(m.configPath, original, os.FileMode(backup.OriginalMode)); err != nil {
			return errors.New("restore WAN configuration")
		}
	} else if err := removeRegularFile(m.configPath); err != nil {
		return err
	}
	if backup.Line == nil {
		if err := m.reloadWAN(ctx); err != nil {
			return err
		}
	}
	if !backup.RestoreOptions {
		return removeRegularFile(m.optionsPath())
	}
	if err := writeSecureFile(m.optionsPath(), options, 0600); err != nil {
		return errors.New("restore PPPoE credentials")
	}
	if backup.RestartService {
		// During agent startup pppd is ordered after the agent. Queue it
		// without waiting for the agent to finish its own recovery.
		if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "--no-block", "start", pppoeService); err != nil {
			return errors.New("resume restored PPPoE service")
		}
	}
	return nil
}

func (m *PPPoEManager) RecoverPending(ctx context.Context) error {
	if err := m.ensureDirs(); err != nil {
		return err
	}
	if err := recoverTransactionJournal(ctx, m.statePath, true, func(ctx context.Context, id string) error {
		return m.rollback(ctx, id, false, true)
	}); err != nil {
		return err
	}
	entries, err := os.ReadDir(m.statePath)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() && validStaticWANTransactionID(entry.Name()) {
			if err := m.rollback(ctx, entry.Name(), false, true); err != nil {
				return fmt.Errorf("recover PPPoE transaction %s: %w", entry.Name(), err)
			}
		}
	}
	return nil
}

func (m *PPPoEManager) Reconnect(ctx context.Context, revision *uint64) error {
	return m.withProfileChange(ctx, revision, true, func(options []byte, _ wanProfileInput) error {
		if len(options) == 0 {
			return ErrPPPoENotConnected
		}
		if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "restart", pppoeService); err != nil {
			return errors.New("restart PPPoE service")
		}
		return nil
	})
}

func (m *PPPoEManager) Status() (PPPoEStatus, error) {
	result := PPPoEStatus{State: "disconnected", Interface: roles.WANPPP}
	info, err := os.Lstat(filepath.Join(m.activePath, "options"))
	if errors.Is(err, fs.ErrNotExist) {
		return result, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return result, errors.New("PPPoE credential file is unsafe")
	}
	result.Configured = true
	if data, err := loadPPPoEOptions(m.optionsPath()); err == nil {
		if config, err := parsePPPoEOptions(data); err == nil {
			result.MTU, result.MRU = config.MTU, config.MRU
		}
	}
	address, peer, err := m.readPPP()
	service, serviceErr := m.run(context.Background(), "/usr/bin/systemctl", "--system", "is-active", pppoeService)
	if err == nil && address != "" && serviceErr == nil && strings.TrimSpace(service) == "active" {
		result.State, result.Address, result.PeerAddress = "connected", address, peer
		return result, nil
	}
	result.State = "connecting"
	journal, err := m.run(context.Background(), "/usr/bin/journalctl", "--unit="+pppoeService,
		"--since="+info.ModTime().UTC().Format("2006-01-02 15:04:05 UTC"), "--lines=30", "--no-pager", "--output=cat")
	if err == nil {
		var authFailed, noPeer, reconnecting bool
		for _, line := range strings.Split(strings.ToLower(journal), "\n") {
			switch {
			case strings.Contains(line, "authentication failed"):
				authFailed = true
			case strings.Contains(line, "timeout waiting for pado"), strings.Contains(line, "no pppoe access concentrator"), strings.Contains(line, "no response to padi"):
				noPeer = true
			case strings.Contains(line, "connection terminated"), strings.Contains(line, "modem hangup"):
				reconnecting = true
			}
		}
		switch {
		case authFailed:
			result.State = "auth_failed"
		case noPeer:
			result.State = "no_peer"
		case reconnecting:
			result.State = "reconnecting"
		}
	}
	return result, nil
}

func readPPPoEInterface() (string, string, error) {
	iface, err := net.InterfaceByName(roles.WANPPP)
	if err != nil {
		return "", "", err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return "", "", err
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() != nil {
			return ipNet.IP.String(), "", nil
		}
	}
	return "", "", ErrPPPoENotConnected
}

func (m *PPPoEManager) ensureDirs() error {
	for _, directory := range []string{m.statePath, m.activePath} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return errors.New("prepare PPPoE storage")
		}
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("unsafe PPPoE storage")
		}
		if err := os.Chmod(directory, 0700); err != nil {
			return errors.New("secure PPPoE storage")
		}
	}
	return nil
}

func (m *PPPoEManager) transactionDirectory(id string) (string, error) {
	directory := filepath.Join(m.statePath, id)
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", ErrPPPoETransaction
	}
	return directory, nil
}

func (m *PPPoEManager) removeTransaction(directory string) error {
	return removeTransactionSnapshot(directory, "original", "previous-options", "retired-options", "backup.json")
}

func (m *PPPoEManager) startRollback(ctx context.Context, id string) error {
	unit := pppoeUnitPrefix + id
	args := []string{"--system", "--quiet", "--no-block", "--collect", "--unit=" + unit,
		"--on-active=120s", "--timer-property=AccuracySec=1s", "--property=Type=oneshot",
		"--property=User=root", "--property=StateDirectory=debian-router-agent",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
		"--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
		"--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK",
		"--property=ReadWritePaths=/etc/systemd/network", "--", m.executable, "rollback-pppoe", id}
	if _, err := m.run(ctx, "/usr/bin/systemd-run", args...); err != nil {
		return errors.New("arm independent PPPoE rollback")
	}
	state, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=ActiveState", "--value", unit+".timer")
	if err != nil || strings.TrimSpace(state) != "active" {
		_, _ = m.run(ctx, "/usr/bin/systemctl", "--system", "stop", unit+".timer", unit+".service")
		return errors.New("PPPoE rollback timer is not active")
	}
	return nil
}

func (m *PPPoEManager) stopRollback(ctx context.Context, id string, required bool) error {
	unit := pppoeUnitPrefix + id
	state, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=LoadState", "--value", unit+".timer")
	if err != nil {
		return errors.New("inspect PPPoE rollback timer")
	}
	if strings.TrimSpace(state) != "loaded" {
		if required {
			return ErrPPPoETransaction
		}
		return nil
	}
	if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "stop", unit+".timer"); err != nil {
		return errors.New("stop PPPoE rollback timer")
	}
	state, err = m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=ActiveState", "--value", unit+".timer")
	if active := strings.TrimSpace(state); err != nil || active == "active" || active == "activating" {
		return errors.New("PPPoE rollback timer is still active")
	}
	return nil
}
