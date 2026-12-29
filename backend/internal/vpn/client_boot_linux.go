package vpn

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"golang.org/x/sys/unix"
)

// The profile, its generations, and the lifetime of the interface do not
// control this record. Never persist an ifindex or a permit to forward.
const GuardPath = "/var/lib/debian-router-agent/vpn-guard.json"
const holdTable = "b5_wireguard_hold"

type bootPolicy struct {
	LAN    string    `json:"lan"`
	Client Selection `json:"client"`
}

func (p bootPolicy) valid() bool {
	return roles.ValidInterfaceName(p.LAN) && p.LAN != "lo" && p.Client.Mode == "kill" &&
		(ClientProfile{Selected: p.Client}).validSelection()
}

func (p bootPolicy) encode() []byte {
	data, _ := json.Marshal(p)
	record, _ := json.Marshal(struct {
		Policy   bootPolicy `json:"policy"`
		Checksum string     `json:"sha256"`
	}{p, fmt.Sprintf("%x", sha256.Sum256(data))})
	return record
}

func decodePolicy(data []byte) (bootPolicy, error) {
	var record struct {
		Policy bootPolicy `json:"policy"`
	}
	if json.Unmarshal(data, &record) != nil || !record.Policy.valid() || !bytes.Equal(data, record.Policy.encode()) {
		return bootPolicy{}, stale
	}
	return record.Policy, nil
}

func readPolicy(path string) (bootPolicy, error) {
	dir := filepath.Dir(path)
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return bootPolicy{}, nil
	}
	if !privateClientDir(dir) {
		return bootPolicy{}, stale
	}
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return bootPolicy{}, nil
	}
	if err != nil || !privateClientFile(fi) {
		return bootPolicy{}, stale
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return bootPolicy{}, stale
	}
	return decodePolicy(data)
}

func syncPolicyDir(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (p bootPolicy) commit(path string) error {
	old, err := readPolicy(path)
	if err != nil || !p.valid() || !privateClientDir(filepath.Dir(path)) {
		return stale
	}
	if old == p {
		return syncPolicyDir(path)
	}
	if old != (bootPolicy{}) {
		return conflict
	}
	temp := path + "." + rand.Text()
	if err := writeClosed(temp, p.encode()); err != nil {
		return err
	}
	defer os.Remove(temp)
	if err := unix.Renameat2(unix.AT_FDCWD, temp, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return syncPolicyDir(path)
}

// Serialize early restoration (including service restarts) with CLI writes.
// An upgrade may already own the installation lock when it starts the gate.
func lockGuard(write bool) (*os.File, error) {
	flags := os.O_RDONLY | unix.O_NOFOLLOW
	if write {
		flags = os.O_CREATE | os.O_RDWR | unix.O_NOFOLLOW
	}
	lock, err := os.OpenFile("/run/lock/debian-router-vpn-guard.lock", flags, 0600)
	if !write && os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, stale
	}
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		lock.Close()
		return nil, errors.New("vpn_busy")
	}
	return lock, nil
}

func (p bootPolicy) release(g clientGuard) error {
	saved, err := readPolicy(GuardPath)
	if err != nil || !g.present() || g.index != 0 || saved != p {
		return stale
	}
	// Until live removal succeeds, a crash must still restore the block.
	if err := batch(g.deleteRules()); err != nil {
		return err
	}
	if err := os.Remove(GuardPath); err != nil {
		_, repair := p.replace(clientGuard{}, 0)
		return errors.Join(err, repair)
	}
	return syncPolicyDir(GuardPath)
}

func hasTable(tables, name string) bool { return strings.Contains(tables, "table inet "+name+"\n") }

func (p bootPolicy) inspect(tables string) (clientGuard, error) {
	return p.inspectLayout(tables, false)
}

func (p bootPolicy) inspectLayout(tables string, migrate bool) (clientGuard, error) {
	if !hasTable(tables, guardTable) {
		return clientGuard{}, nil
	}
	body, err := command(nil, nft, "-nn", "-s", "-y", "list", "table", "inet", guardTable)
	if err != nil || !p.valid() {
		return clientGuard{}, stale
	}
	g, err := p.Client.inspectGuard(p.LAN, body)
	if err != nil && migrate {
		return p.Client.inspectGuardLayout(p.LAN, body, true)
	}
	return g, err
}

// If the selector is unreadable, isolate the entire assigned LAN. A
// forward-only block would still allow local DNS, proxies or an echo reply
// via the WAN before the LAN route exists. Keep separate management and
// the console available. Never replace an unrecognized table.
func holdRules(lan string) string {
	return fmt.Sprintf(`table inet b5_wireguard_hold {
 chain guard_v1 {
  type filter hook forward priority -21; policy drop;
 }
 chain isolate {
  type filter hook input priority -21; policy accept;
  iifname %q counter drop
 }
}
`, lan)
}

func checkHold(lan string) error {
	body, err := command(nil, nft, "-nn", "-s", "-y", "list", "table", "inet", holdTable)
	if err != nil || strings.Join(strings.Fields(body), " ") != strings.Join(strings.Fields(holdRules(lan)), " ") {
		return stale
	}
	return nil
}

func holdForwarding(a roles.Resolver) error {
	if !roles.ValidInterfaceName(a.LAN) || a.LAN == a.Management || a.LAN == a.WAN || a.LAN == "lo" {
		return invalid
	}
	if checkHold(a.LAN) == nil {
		return nil
	}
	if err := batch("create table inet " + holdTable + "\n" + holdRules(a.LAN)); err != nil {
		return err
	}
	return checkHold(a.LAN)
}

func (p bootPolicy) restore(a roles.Resolver, tables string, apply bool) (string, error) {
	held := hasTable(tables, holdTable)
	if held && (!apply || checkHold(a.LAN) != nil) {
		return "error", stale
	}
	if p == (bootPolicy{}) {
		if held {
			return "error", stale
		}
		if !hasTable(tables, guardTable) {
			// A missing grant never starts a VPN. A confirmed strict grant
			// with a missing guard, however, requires quarantine.
			if intent, e := readStartup(StartupPath); e != nil || intent.Strict {
				return "error", stale
			}
			return "off", nil
		}
		// Upgrade from the kernel-only implementation. Adopt only an exact
		// match to a verified live owner and the current, valid strict profile.
		c, err := currentClient()
		if !apply || err != nil {
			return "error", stale
		}
		p = bootPolicy{a.LAN, c.Profile.Selected}
		if _, err = p.inspectLayout(tables, true); err != nil || p.commit(GuardPath) != nil {
			return "error", stale
		}
	}
	// A valid checksum alone does not bind this selector to the grant.
	// An older file on the same LAN could protect a different device.
	intent, readErr := readStartup(StartupPath)
	if intent.Strict && (intent.Ports != a || !intent.matchesGuard(p)) {
		return "error", stale
	}
	if readErr != nil {
		c, e := currentClient()
		if e != nil || c.Profile.Selected != p.Client {
			return "error", stale
		}
	}
	if p.LAN != a.LAN {
		return "error", stale
	}
	g, err := p.inspectLayout(tables, apply)
	if err != nil {
		return "error", err
	}
	state := "waiting"
	if g.index > 0 {
		c, err := currentClient()
		if err == nil && c.Profile.Selected == p.Client && c.status(a).Active {
			state = "ready"
		} else if !apply {
			return "error", stale
		}
	}
	if !g.present() || g.legacy || g.index > 0 && state != "ready" {
		if !apply {
			return "error", stale
		}
		if _, err = p.replace(g, 0); err != nil {
			return "error", err
		}
	}
	if held {
		if err := batch("delete chain inet " + holdTable + " guard_v1\ndelete table inet " + holdTable + "\n"); err != nil {
			return "error", err
		}
	}
	return state, nil
}

// BootGuard is root-only and does not start a tunnel. With a verified
// quarantine, allow management to recover but never report VPN readiness.
func BootGuard(action string, a roles.Resolver) (string, error) {
	if os.Geteuid() != 0 || action != "apply" && action != "verify" {
		return "error", invalid
	}
	lock, err := lockGuard(action == "apply")
	if err != nil {
		return "error", err
	}
	if lock != nil {
		defer lock.Close()
	}
	p, err := readPolicy(GuardPath)
	if err == nil {
		var tables string
		tables, err = command(nil, nft, "list", "tables")
		if err == nil {
			var state string
			state, err = p.restore(a, tables, action == "apply")
			if err == nil {
				return state, nil
			}
		}
	}
	if action == "apply" {
		return "error", holdForwarding(a)
	}
	return "error", err
}
