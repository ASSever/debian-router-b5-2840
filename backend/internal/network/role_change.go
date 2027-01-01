package network

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	roleChangeWindow = 5 * time.Minute
	roleTimerPrefix  = "debian-router-roles-revert-"
)

var (
	ErrRoleRevision = errors.New("role_revision_conflict")
	ErrRoleCables   = errors.New("disconnect_wan_and_lan")
	ErrRoleReadback = errors.New("role_readback_failed")
)

type RoleState struct {
	Assignment roles.Resolver `json:"assignment"`
	Presence   RolePresence   `json:"presence"`
	Revision   uint64         `json:"revision"`
	Pending    *RolePlan      `json:"pending,omitempty"`
	LANHeld    bool           `json:"lan_held"`
}

type profileAccess struct {
	Group uint32
	Mode  os.FileMode
}

type roleChangeRecord struct {
	Access               map[string]profileAccess `json:",omitempty"`
	Foundation           bool                     `json:",omitempty"`
	Plan                 RolePlan
	Boot                 string
	WAN                  []byte
	LAN                  []byte
	WANMode              os.FileMode
	LANMode              os.FileMode
	Firewall             bool
	FirewallZoneRevision *int `json:",omitempty"`
	MQTT                 bool
}

func roleRevision(j *transactionJournal) uint64 {
	if j == nil {
		return 0
	}
	if j.Stage == confirmed {
		return j.CandidateRevision
	}
	return j.BaseRevision
}

func (m *StaticWANManager) RoleState() (RoleState, error) {
	assignment := roles.Active()
	links, err := ReadHardwareInterfaces()
	if err != nil {
		return RoleState{}, err
	}
	j, err := readTransactionJournal(m.statePath)
	if err != nil {
		return RoleState{}, err
	}
	state := RoleState{Assignment: assignment, Presence: ObserveRolePresence(assignment, links), Revision: roleRevision(j)}
	state.LANHeld, err = m.RoleLANHeld()
	if err != nil {
		return RoleState{}, err
	}
	if j != nil && j.Kind == "roles" && !j.terminal() {
		record, err := m.readRoleChange(j.ID)
		if err != nil {
			return RoleState{}, err
		}
		state.Pending = &record.Plan
	}
	return state, nil
}

func (m *StaticWANManager) roleChangePath(id string) string {
	return filepath.Join(filepath.Dir(m.statePath), "role-changes", id+".json")
}

func (m *StaticWANManager) readRoleChange(id string) (roleChangeRecord, error) {
	if !validStaticWANTransactionID(id) {
		return roleChangeRecord{}, ErrStaticWANTransaction
	}
	data, exists, _, err := readStaticWANFile(m.roleChangePath(id))
	var record roleChangeRecord
	if err != nil || !exists || json.Unmarshal(data, &record) != nil {
		return record, ErrStaticWANTransaction
	}
	if revision := record.FirewallZoneRevision; revision != nil &&
		(!record.Firewall || *revision < 0 || *revision > firewallZonesRevision) {
		return record, ErrStaticWANTransaction
	}
	return record, nil
}

func (m *StaticWANManager) buildRoleChange(ctx context.Context, binding RoleBinding, revision uint64) (roleChangeRecord, error) {
	if m.vpnPortsReserved() {
		return roleChangeRecord{}, ErrRoleExternalProfile
	}
	var record roleChangeRecord
	if c, err := m.readRouting(); err != nil || c.Backup != nil {
		return record, ErrRoleExternalProfile
	}
	if config, err := ManagedLAN(m.lanPath()); err != nil || bridgeOf(config) != nil {
		return record, ErrRoleExternalProfile
	}
	if roles.InstalledSnapshot(m.executable) == "" {
		return record, ErrRoleExternalProfile
	}
	j, err := readTransactionJournal(m.statePath)
	if err != nil {
		return record, err
	}
	if j != nil && !j.terminal() {
		return record, ErrStaticWANPending
	}
	if revision != roleRevision(j) {
		return record, ErrRoleRevision
	}
	if held, err := m.RoleLANHeld(); err != nil || held {
		return record, errors.Join(ErrStaticWANPending, err)
	}
	links, err := ReadHardwareInterfaces()
	if err != nil {
		return record, err
	}
	record.Plan, err = PlanRoleChange(roles.Active(), links, binding, revision)
	if err != nil {
		return record, err
	}
	activeLine, err := wanLineActive(m.configPath)
	if _, pppoe := os.Lstat(filepath.Join(pppoeActivePath, "options")); err != nil || activeLine || !errors.Is(pppoe, fs.ErrNotExist) {
		return record, ErrRoleExternalProfile
	}
	record.WAN, record.WANMode, err = m.ownedRoleProfile(ctx, m.configPath, record.Plan.Current.WAN, binding.WAN)
	if err != nil {
		return record, err
	}
	record.LAN, record.LANMode, err = m.ownedRoleProfile(ctx, m.lanPath(), record.Plan.Current.LAN, binding.LAN)
	if err != nil {
		return record, err
	}
	firewall, err := m.readFirewall()
	if err != nil {
		return record, err
	}
	record.Firewall = firewall != nil
	if firewall != nil {
		record.FirewallZoneRevision = &firewall.ZoneRevision
	}
	mqtt, _ := m.run(ctx, "/usr/bin/systemctl", "is-active", "debian-router-mqtt.service")
	record.MQTT = strings.TrimSpace(mqtt) == "active"
	record.Boot, err = currentBoot()
	return record, err
}

func (m *StaticWANManager) ownedRoleProfile(ctx context.Context, path, current, next string) ([]byte, os.FileMode, error) {
	output, err := m.run(ctx, "/usr/bin/networkctl", "--json=short", "status", current)
	var status struct{ NetworkFile string }
	if err != nil || json.Unmarshal([]byte(output), &status) != nil || status.NetworkFile != path {
		return nil, 0, ErrRoleExternalProfile
	}
	data, exists, mode, err := readStaticWANFile(path)
	if err != nil || !exists {
		return nil, 0, ErrRoleExternalProfile
	}
	if _, err := rebindRoleProfile(data, current, next); err != nil {
		return nil, 0, err
	}
	return data, mode.Mode().Perm(), nil
}

func (m *StaticWANManager) PreviewRoles(ctx context.Context, binding RoleBinding, revision uint64) (RolePlan, error) {
	record, err := m.buildRoleChange(ctx, binding, revision)
	return record.Plan, err
}

func (m *StaticWANManager) ApplyRoles(ctx context.Context, binding RoleBinding, revision uint64) (StaticWANTransaction, error) {
	var reply StaticWANTransaction
	err := withFileLock(wanLockPath(m.statePath), func() error {
		record, err := m.buildRoleChange(ctx, binding, revision)
		if err != nil {
			return err
		}
		id, err := newStaticWANTransactionID()
		if err != nil {
			return err
		}
		return m.startRolePlan(ctx, record, id, &reply)
	})
	return reply, err
}

// startRolePlan owns the only decision when the two physical ports trade
// roles. No coordinator timer is nested around the cable isolation timer.
func (m *StaticWANManager) startRolePlan(ctx context.Context, record roleChangeRecord, id string, reply *StaticWANTransaction) error {
	binding := record.Plan.Binding
	for _, name := range []string{binding.WAN, binding.LAN} {
		carrier := readCarrier(filepath.Join(sysfsInterfacesDirectory, name, "carrier"))
		if carrier == nil || *carrier {
			return ErrRoleCables
		}
	}
	if err := m.managementGuard(ctx, "verify-access"); err != nil {
		return err
	}
	if !validStaticWANTransactionID(id) {
		return ErrStaticWANTransaction
	}
	path := m.roleChangePath(id)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := writeJSONFile(path, record); err != nil {
		return err
	}
	deadline := m.now().Add(roleChangeWindow).UTC().Truncate(time.Second).Add(time.Second)
	j, err := beginTransactionJournal(m.statePath, id, "roles", deadline)
	if err != nil {
		return errors.Join(err, removeRegularFile(path))
	}
	if err := m.scheduleRoleWorker(ctx, id, "rollback", roleTimerPrefix+id,
		"--on-calendar="+deadline.Format("2006-01-02 15:04:05 UTC")); err != nil {
		return errors.Join(err, m.finishRoleChange(ctx, j, rolledBack))
	}
	if err := m.managementGuard(ctx, "transition"); err != nil {
		return errors.Join(err, m.finishRoleChange(ctx, j, rolledBack))
	}
	if err := m.scheduleRoleWorker(ctx, id, "apply", "debian-router-roles-apply-"+id, "--on-active=1s"); err != nil {
		return errors.Join(err, m.finishRoleChange(ctx, j, rolledBack))
	}
	*reply = StaticWANTransaction{ID: id, ExpiresAt: deadline}
	return nil
}

func (m *StaticWANManager) scheduleRoleWorker(ctx context.Context, id, operation, unit, schedule string) error {
	roleFile := roles.InstalledSnapshot(m.executable)
	if roleFile == "" {
		return ErrRoleExternalProfile
	}
	_, err := m.run(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--unit="+unit,
		schedule, "--timer-property=AccuracySec=1s",
		"--property=Type=oneshot", "--property=TimeoutStartSec=90s", "--property=SupplementaryGroups=debian-router-agent",
		"--property=ProtectHome=yes", "--property=PrivateTmp=yes", "--property=NoNewPrivileges=yes",
		"--property=ProtectSystem=strict", "--property=CapabilityBoundingSet=",
		"--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK",
		"--property=ReadWritePaths=/etc/systemd/network /run/lock "+filepath.Dir(m.statePath)+" "+filepath.Dir(roleFile),
		"--property=Restart=on-failure", "--property=RestartSec=5s", "--",
		m.executable, "role-worker", operation, id)
	if err != nil {
		return err
	}
	state, err := m.run(ctx, "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", unit+".timer")
	if err != nil || strings.TrimSpace(state) != "active" {
		return errors.New("network role worker timer is not active")
	}
	return nil
}

func (m *StaticWANManager) RoleWorker(ctx context.Context, operation, id string) error {
	if !validStaticWANTransactionID(id) {
		return ErrStaticWANTransaction
	}
	if operation == "refresh" {
		record, err := m.readRoleChange(id)
		if err != nil {
			return err
		}
		return m.refreshRoleConsumers(ctx, record)
	}
	if operation != "apply" && operation != "rollback" {
		return ErrStaticWANTransaction
	}
	err := withFileLock("/run/lock/debian-router-install.lock", func() error {
		return m.transitionRoles(ctx, operation, id)
	})
	if err != nil && operation == "apply" {
		recovery, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return errors.Join(err, m.RequestRoleRollback(recovery, id))
	}
	return err
}

func (m *StaticWANManager) transitionRoles(ctx context.Context, operation, id string) error {
	var record roleChangeRecord
	start := false
	err := withFileLock(wanLockPath(m.statePath), func() error {
		j, err := readTransactionJournal(m.statePath)
		if err != nil || j == nil || j.ID != id || j.Kind != "roles" {
			return err
		}
		if j.terminal() {
			if _, err := os.Lstat(m.roleChangePath(id)); errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return m.finishRoleChange(ctx, j, j.Stage)
		}
		if operation == "apply" && j.Stage != prepared {
			return nil
		}
		record, err = m.readRoleChange(id)
		if err != nil {
			return err
		}
		if operation == "rollback" && j.Stage == prepared {
			return m.finishRoleChange(ctx, j, rolledBack)
		}
		if err := m.managementGuard(ctx, "transition"); err != nil {
			return err
		}
		if operation == "apply" {
			links, err := ReadHardwareInterfaces()
			if err != nil {
				return err
			}
			if roles.Active() != record.Plan.Current {
				return ErrRoleRevision
			}
			if _, err := PlanRoleChange(record.Plan.Current, links, record.Plan.Binding, record.Plan.Revision); err != nil {
				return err
			}
			for _, name := range []string{record.Plan.Current.WAN, record.Plan.Current.LAN} {
				carrier := readCarrier(filepath.Join(sysfsInterfacesDirectory, name, "carrier"))
				if carrier == nil || *carrier {
					return m.finishRoleChange(ctx, j, rolledBack)
				}
			}
			start = true
			return j.set(m.statePath, applying)
		}
		start = true
		return j.set(m.statePath, rollingBack)
	})
	if err != nil || !start {
		return err
	}
	if err := m.updateRoleConsumers(ctx, operation, id, record); err != nil {
		// If Apply fails, the independent timer can recover even when the
		// caller lost its browser or management path.
		return err
	}
	return withFileLock(wanLockPath(m.statePath), func() error {
		j, err := readTransactionJournal(m.statePath)
		if err != nil || j == nil || j.ID != id || j.Kind != "roles" {
			return errors.Join(ErrStaticWANTransaction, err)
		}
		target, stage := record.Plan.Current, rollingBack
		if operation == "apply" {
			target, stage = record.Plan.Candidate, applying
		}
		actual, err := roles.Load(roles.InstalledSnapshot(m.executable))
		if err != nil || actual != target || j.Stage != stage {
			return errors.Join(err, ErrRoleReadback)
		}
		if err := m.managementGuard(ctx, "verify"); err != nil {
			return err
		}
		if operation == "apply" {
			return j.set(m.statePath, pending)
		}
		return m.finishRoleChange(ctx, j, rolledBack)
	})
}

// Older role records contain only the enabled bit. Preserve a surviving
// zone revision before restoreFirewall removes the current runtime state.
// Without that evidence an older record retains its legacy policy.
func (m *StaticWANManager) preserveRoleFirewall(id string, record roleChangeRecord) error {
	if !record.Firewall || record.FirewallZoneRevision != nil {
		return nil
	}
	state, err := m.readFirewall()
	if err != nil || state == nil {
		return err
	}
	record.FirewallZoneRevision = &state.ZoneRevision
	return writeJSONFile(m.roleChangePath(id), record)
}

func (m *StaticWANManager) updateRoleConsumers(ctx context.Context, operation, id string, record roleChangeRecord) error {
	if err := m.preserveRoleFirewall(id, record); err != nil {
		return err
	}
	units := []string{"debian-router-api.service", "debian-router-agent.service"}
	if record.MQTT {
		units = append(units, "debian-router-mqtt.service")
	}
	if _, err := m.run(ctx, "/usr/bin/systemctl", append([]string{"stop"}, units...)...); err != nil {
		return err
	}
	if err := m.syncLAN(ctx, nil, false); err != nil {
		return err
	}
	if err := m.restoreFirewall(ctx); err != nil {
		return err
	}

	target, wan, lan := record.Plan.Current, record.WAN, record.LAN
	if operation == "apply" {
		target = record.Plan.Candidate
		var err error
		wan, err = rebindRoleProfile(wan, record.Plan.Current.WAN, target.WAN)
		if err != nil {
			return err
		}
		lan, err = rebindRoleProfile(lan, record.Plan.Current.LAN, target.LAN)
		if err != nil {
			return err
		}
	}
	if operation == "rollback" {
		// After a cable swap the old LAN may still be cabled to the upstream
		// network. The original profiles can return independently of the
		// browser, but that physical link stays quarantined until acknowledged.
		carrier := readCarrier(filepath.Join(sysfsInterfacesDirectory, target.LAN, "carrier"))
		if carrier == nil || *carrier {
			if err := m.holdRoleLAN(ctx, target.LAN); err != nil {
				return err
			}
		}
	}
	path := roles.InstalledSnapshot(m.executable)
	if path == "" {
		return ErrRoleExternalProfile
	}
	assignment, err := json.Marshal(target)
	if err != nil {
		return err
	}
	if err := writeAtomicFile(m.configPath, wan, record.WANMode); err != nil {
		return err
	}
	if err := writeAtomicFile(m.lanPath(), lan, record.LANMode); err != nil {
		return err
	}
	if err := writeAtomicFile(path, append(assignment, '\n'), 0444); err != nil {
		return err
	}
	if _, err := m.run(ctx, "/usr/bin/networkctl", "reload"); err != nil {
		return err
	}
	for _, name := range []string{target.WAN, target.LAN} {
		if _, err := os.Stat(filepath.Join(sysfsInterfacesDirectory, name)); errors.Is(err, fs.ErrNotExist) && operation == "rollback" {
			continue
		}
		if _, err := m.run(ctx, "/usr/bin/networkctl", "reconfigure", name); err != nil {
			return err
		}
	}
	if _, err := m.run(ctx, m.executable, "role-worker", "refresh", id); err != nil {
		return err
	}
	if err = m.restoreRoleAccess(record); err != nil {
		return err
	}
	_, err = m.run(ctx, "/usr/bin/systemctl", append([]string{"start"}, units...)...)
	return err
}

// Forwarding snapshots are specific to the current boot and interface
// assignment. Only the policy revision follows the roles across a swap.
func (m *StaticWANManager) resetRoleFirewall(record roleChangeRecord) error {
	if !record.Firewall {
		return nil
	}
	boot, err := currentBoot()
	if err != nil {
		return err
	}
	state := firewallState{Boot: boot, Interfaces: map[string]forwardingSnapshot{}}
	if record.FirewallZoneRevision != nil {
		state.ZoneRevision = *record.FirewallZoneRevision
	}
	return writeJSONFile(m.firewallPath(), &state)
}

func (m *StaticWANManager) refreshRoleConsumers(ctx context.Context, record roleChangeRecord) error {
	lan, err := ManagedLAN(m.lanPath())
	if err != nil {
		return err
	}
	if err := m.resetRoleFirewall(record); err != nil {
		return err
	}
	// syncLAN installs rules from this state, or defers until ResumeRoleLAN.
	if err := m.syncLAN(ctx, lan, false); err != nil {
		return err
	}
	carrier := readCarrier(filepath.Join(sysfsInterfacesDirectory, roles.Active().WAN, "carrier"))
	if record.Firewall && carrier != nil && *carrier {
		state, err := m.readFirewall()
		if err != nil {
			return err
		}
		return m.syncFirewallRoute(ctx, state)
	}
	return nil
}

func (m *StaticWANManager) ConfirmRoles(ctx context.Context, id string) error {
	return withFileLock(wanLockPath(m.statePath), func() error {
		j, err := readTransactionJournal(m.statePath)
		if err != nil || j == nil || j.ID != id || j.Kind != "roles" {
			return errors.Join(ErrStaticWANTransaction, err)
		}
		if j.Stage == confirmed {
			return m.finishRoleChange(ctx, j, confirmed)
		}
		if j.Stage != pending || !m.now().Before(j.Deadline) {
			return ErrStaticWANNotConfirmed
		}
		record, err := m.readRoleChange(id)
		if err != nil {
			return err
		}
		assignment := roles.Active()
		if assignment != record.Plan.Candidate {
			return ErrRoleReadback
		}
		links, err := ReadHardwareInterfaces()
		if err != nil {
			return err
		}
		if _, err := PlanRoleChange(record.Plan.Current, links, record.Plan.Binding, record.Plan.Revision); err != nil {
			return err
		}
		for _, name := range []string{assignment.WAN, assignment.LAN} {
			link := findRoleInterface(links, name)
			if link.Carrier == nil || !*link.Carrier {
				return ErrRoleReadback
			}
		}
		if _, _, err := m.ownedRoleProfile(ctx, m.configPath, assignment.WAN, assignment.WAN); err != nil {
			return err
		}
		if _, _, err := m.ownedRoleProfile(ctx, m.lanPath(), assignment.LAN, assignment.LAN); err != nil {
			return err
		}
		wan, err := m.readStatus(assignment.WAN)
		if err != nil || len(wan.Addresses) == 0 {
			return ErrRoleReadback
		}
		lan, err := m.readStatus(assignment.LAN)
		if err != nil || len(lan.Addresses) == 0 {
			return ErrRoleReadback
		}
		if record.Foundation {
			cfg, err := ManagedLAN(m.lanPath())
			if err != nil || cfg == nil || !m.lanMatches(ctx, *cfg, lanEndpoint(*cfg).Gateway) || !m.wanModeMatches(ctx, staticWANRecord{DHCP: true, VerifyWANMode: true}) {
				return ErrRoleReadback
			}
		}
		if record.Firewall {
			state, err := m.readFirewall()
			if err != nil || state == nil || m.syncFirewallRoute(ctx, state) != nil || !m.firewallReady(ctx) {
				return ErrRoleReadback
			}
		}
		if err := m.managementGuard(ctx, "verify-access"); err != nil {
			return err
		}
		if !m.now().Before(j.Deadline) {
			return ErrStaticWANNotConfirmed
		}
		if err := m.finishRoleChange(ctx, j, confirmed); err != nil {
			return err
		}
		_, err = m.run(ctx, "/usr/bin/systemctl", "stop", roleTimerPrefix+id+".timer")
		return err
	})
}

func (m *StaticWANManager) RequestRoleRollback(ctx context.Context, id string) error {
	if !validStaticWANTransactionID(id) {
		return ErrStaticWANTransaction
	}
	j, err := readTransactionJournal(m.statePath)
	if err != nil || j == nil || j.ID != id || j.Kind != "roles" || j.Stage == confirmed {
		return errors.Join(ErrStaticWANTransaction, err)
	}
	if j.Stage == rolledBack {
		return nil
	}
	return m.scheduleRoleWorker(ctx, id, "rollback", "debian-router-roles-now-"+id, "--on-active=1s")
}

// RecoverRoles schedules restoration when a reboot removed the transient timer.
func (m *StaticWANManager) RecoverRoles(ctx context.Context) (bool, error) {
	j, err := readTransactionJournal(m.statePath)
	if err != nil || j == nil || j.Kind != "roles" {
		return false, err
	}
	if j.terminal() {
		// A crash can leave the union installed between the durable decision
		// and the final readback. Do not start a second role transaction.
		if _, err := os.Lstat(m.roleChangePath(j.ID)); errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, withFileLock(wanLockPath(m.statePath), func() error {
			current, err := readTransactionJournal(m.statePath)
			if err != nil || current == nil || current.ID != j.ID || current.Stage != j.Stage {
				return errors.Join(err, ErrRoleRevision)
			}
			return m.finishRoleChange(ctx, current, current.Stage)
		})
	}
	record, err := m.readRoleChange(j.ID)
	if err != nil {
		return false, err
	}
	boot, err := currentBoot()
	if err != nil {
		return false, err
	}
	if record.Boot == boot {
		return false, nil
	}
	if j.Stage == rollingBack {
		for _, prefix := range []string{"debian-router-roles-now-", roleTimerPrefix} {
			state, err := m.run(ctx, "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", prefix+j.ID+".service")
			if err != nil {
				return false, err
			}
			switch strings.TrimSpace(state) {
			case "active", "activating", "reloading":
				return true, nil
			}
		}
	}
	return true, m.RequestRoleRollback(ctx, j.ID)
}
