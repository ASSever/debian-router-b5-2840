package vpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const StartupPath = "/var/lib/debian-router-agent/vpn-startup.json"

// A grant is local to one exact generation, set of ports and DNS choice.
// Keep the token even after cancellation to reject delayed confirmations.
type startupPolicy struct {
	Strict     bool           `json:"strict,omitempty"`
	Token      string         `json:"token"`
	Role       string         `json:"role,omitempty"`
	Generation string         `json:"generation,omitempty"`
	Digest     string         `json:"digest,omitempty"`
	Ports      roles.Resolver `json:"ports"`
	Resolver   string         `json:"resolver,omitempty"`
}

func (p startupPolicy) valid() bool {
	if !id.MatchString(p.Token) {
		return false
	}
	if p.Role == "" {
		return p == (startupPolicy{Token: p.Token})
	}
	if p.Role != "client" && p.Role != "server" || !id.MatchString(p.Generation) || len(p.Digest) != 64 || !id.MatchString(p.Digest[:32]) || !id.MatchString(p.Digest[32:]) {
		return false
	}
	a := p.Ports
	if !roles.ValidInterfaceName(a.WAN) || !roles.ValidInterfaceName(a.LAN) || !roles.ValidInterfaceName(a.Management) || a.LAN == a.WAN || a.WAN == a.Management || a.LAN == a.Management {
		return false
	}
	if p.Strict && p.Role != "client" {
		return false
	}
	if p.Resolver != "" {
		addr, e := netip.ParseAddr(p.Resolver)
		if e != nil || !ipv4(addr) || p.Role != "client" {
			return false
		}
	}
	return true
}

func (p startupPolicy) encode() []byte {
	data, _ := json.Marshal(p)
	record, _ := json.Marshal(struct {
		Intent   startupPolicy `json:"intent"`
		Checksum string        `json:"sha256"`
	}{p, fmt.Sprintf("%x", sha256.Sum256(data))})
	return record
}

func readStartup(path string) (startupPolicy, error) {
	var p startupPolicy
	if _, e := os.Lstat(filepath.Dir(path)); os.IsNotExist(e) {
		return p, nil
	}
	fi, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return p, nil
	}
	if e != nil || !privateClientDir(filepath.Dir(path)) || !privateClientFile(fi) || fi.Size() > 2048 {
		return p, stale
	}
	raw, e := os.ReadFile(path)
	var r struct {
		Intent startupPolicy `json:"intent"`
	}
	if e != nil || json.Unmarshal(raw, &r) != nil || !r.Intent.valid() || !bytes.Equal(r.Intent.encode(), raw) {
		return p, stale
	}
	return r.Intent, nil
}

func (p startupPolicy) revision() string {
	if p.Token == "" {
		return "initial"
	}
	return p.Token
}

func (p startupPolicy) save(path string, previous startupPolicy) (startupPolicy, error) {
	current, e := readStartup(path)
	if e != nil || current != previous {
		return previous, conflict
	}
	p.Token = fmt.Sprintf("%x", []byte(rand.Text())[:16])
	if !p.valid() || !privateClientDir(filepath.Dir(path)) {
		return previous, invalid
	}
	tmp := path + "." + rand.Text()
	if e = writeClosed(tmp, p.encode()); e != nil {
		return previous, e
	}
	defer os.Remove(tmp)
	if e = os.Rename(tmp, path); e != nil {
		return previous, e
	}
	return p, syncPolicyDir(path)
}

// StartupGuardRequired also covers a damaged record. Never bypass
// quarantine merely because the separate selector has disappeared.
func StartupGuardRequired(dir string) bool {
	p, e := readStartup(filepath.Join(dir, filepath.Base(StartupPath)))
	return e != nil || p.Strict
}

func StartupPendingAt(dir string) bool {
	p, e := readStartup(filepath.Join(dir, filepath.Base(StartupPath)))
	return e != nil || p.Role != ""
}

func StartupPending() bool {
	return StartupPendingAt(filepath.Dir(StartupPath))
}

// All callers, including legacy 'disable', hold the installation lock.
// Commit the stop before touching a link, even if cleanup later fails.
func cancelAuto(role string) error {
	p, e := readStartup(StartupPath)
	if e != nil || p.Role != role {
		return e
	}
	if !p.canCancel() {
		return conflict
	}
	_, e = (startupPolicy{}).save(StartupPath, p)
	return e
}

func generationDigest(dir, rev string) string {
	if !id.MatchString(rev) || !privateClientDir(dir) {
		return ""
	}
	path := filepath.Join(dir, rev)
	fi, e := os.Lstat(path)
	if e != nil || !privateClientFile(fi) {
		return ""
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

type startupReport struct {
	Mode         string `json:"mode"`
	Role         string `json:"role,omitempty"`
	Revision     string `json:"revision"`
	ClientActive bool   `json:"client_active"`
	ServerActive bool   `json:"server_active"`
	Reason       string `json:"reason,omitempty"`
	Attempts     int    `json:"attempts,omitempty"`
}

func startupLinks(a roles.Resolver) string {
	for _, dev := range []string{a.WAN, a.LAN} {
		iface, e := net.InterfaceByName(dev)
		if e != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagRunning == 0 {
			if dev == a.WAN {
				return "wan_unavailable"
			}
			return "lan_unavailable"
		}
	}
	return ""
}

func (c clientState) endpointReady(a roles.Resolver) bool {
	path, e := command(nil, ip, "-4", "route", "get", c.Profile.Endpoint.Addr().String())
	return e == nil && strings.Contains(path, " dev "+a.WAN+" ")
}

// Poll only after the finite startup budget ended on a missing dependency.
// A positive transition schedules a new locked check, not a launch grant.
func StartupNetworkReady() bool {
	p, e := readStartup(StartupPath)
	a := roles.Active()
	if e != nil || p.Role == "" || p.Ports != a || startupLinks(a) != "" {
		return false
	}
	if p.Role == "client" {
		c, e := currentClient()
		return e == nil && c.Revision == p.Generation && c.endpointReady(a)
	}
	s, e := current(root)
	return e == nil && s.Revision == p.Generation && s.Server != nil && s.checkTargets(a) == nil
}

func (p startupPolicy) report(a roles.Resolver, start bool) startupReport {
	r := startupReport{Mode: "off", Revision: p.revision(), Role: p.Role}
	fail := func(reason string) startupReport { r.Reason = reason; return r }
	if p.Role != "" {
		r.Mode = "auto"
	}
	c, ce := currentClient()
	s, se := current(root)
	if ce != nil || se != nil {
		return fail("profile_or_key_unavailable")
	}
	cs, ss := c.status(a), s.status()
	r.ClientActive, r.ServerActive = cs.Active, ss.Active
	if p.Role != "" && p.Ports == a {
		if reason := startupLinks(a); reason != "" {
			return fail(reason)
		}
		// Network readiness precedes edge repair. A firewall rebuilt on
		// agent restart can have lost the permits while WAN is still down.
		if p.Role == "client" && c.Revision == p.Generation && !c.endpointReady(a) {
			return fail("wan_route_unavailable")
		}
		if p.Role == "server" && s.Revision == p.Generation && s.Server != nil && s.checkTargets(a) != nil {
			return fail("wan_or_peer_route_unavailable")
		}
	}
	if start && p.Ports == a && (cs.Stale || ss.Stale) && p.repairRuntime(a, c, s, cs, ss) {
		return p.report(a, false)
	}
	if cs.Stale || ss.Stale || cs.Active && ss.Active {
		return fail("interface_or_rules_conflict")
	}
	if p.Role == "" {
		if cs.Active {
			r.Role, r.Mode = "client", "once"
		} else if ss.Active {
			r.Role, r.Mode = "server", "once"
		}
		return r
	}
	if p.Ports != a {
		return fail("roles_changed")
	}
	if p.Role == "client" && ss.Active || p.Role == "server" && cs.Active {
		return fail("other_mode_active")
	}
	if p.Role == "client" {
		if c.Revision != p.Generation || generationDigest(clientRoot, c.Revision) != p.Digest {
			return fail("client_generation_changed")
		}
		resolver, e := c.Profile.resolveDNS(p.Resolver)
		if e != nil || cs.Active && resolver != cs.Resolver {
			return fail("resolver_conflict")
		}
		if (c.Profile.Selected.Mode == "kill") != p.Strict || p.Strict && !cs.guard.present() || !p.Strict && cs.KillSwitch != "off" {
			return fail("protection_missing")
		}
		if cs.Active {
			return r
		}
		if !start {
			return fail("awaiting_start")
		}
		if e = c.start(context.Background(), a, p.Resolver); e != nil {
			return fail("client_route_or_firewall_conflict")
		}
	} else {
		if s.Revision != p.Generation || generationDigest(root, s.Revision) != p.Digest {
			return fail("server_generation_changed")
		}
		if cs.KillSwitch != "off" {
			return fail("protected_client_present")
		}
		if ss.Active {
			return r
		}
		if !start {
			return fail("awaiting_start")
		}
		if e := s.start(context.Background(), a); e != nil {
			return fail("server_port_or_firewall_conflict")
		}
	}
	return p.report(a, false)
}

func confirmStartup(p startupPolicy, role, live string, a roles.Resolver) (startupPolicy, error) {
	if p.Role != "" {
		return p, conflict
	}
	next := startupPolicy{Role: role, Ports: a}
	if role == "client" {
		c, e := currentClient()
		if e != nil {
			return p, e
		}
		cs := c.status(a)
		if !cs.Active || cs.Revision != live {
			return p, conflict
		}
		next.Strict = c.Profile.Selected.Mode == "kill"
		next.Generation, next.Digest = c.Revision, generationDigest(clientRoot, c.Revision)
		if cs.DNSSource == "selected" {
			next.Resolver = cs.Resolver.String()
		}
	} else {
		s, e := current(root)
		if e != nil {
			return p, e
		}
		ss := s.status()
		if !ss.Active || ss.Revision != live {
			return p, conflict
		}
		next.Generation, next.Digest = s.Revision, generationDigest(root, s.Revision)
	}
	if next.Digest == "" || next.report(a, false).Reason != "" {
		return p, conflict
	}
	return next.save(StartupPath, p)
}

// Only a separate local root decision can retire a damaged record.
// Preserve the object without following links and never clear a guard.
func retireInvalid(path string, protected bool) (startupPolicy, error) {
	var empty startupPolicy
	if _, err := readStartup(path); err == nil || !protected || !privateClientDir(filepath.Dir(path)) {
		return empty, conflict
	}
	info, err := os.Lstat(path)
	if err != nil || info.IsDir() {
		return empty, stale
	}
	if err := os.Rename(path, path+".invalid-"+rand.Text()); err != nil {
		return empty, err
	}
	if err := syncPolicyDir(path); err != nil {
		return empty, err
	}
	return empty.save(path, empty)
}

// Rebuild only the exact strict selector of a still-confirmed grant.
// Keep the full hold until the new per-client block has been verified.
func (p startupPolicy) repairGuard(a roles.Resolver) (startupReport, error) {
	var empty startupReport
	if !p.Strict || p.Ports != a || checkHold(a.LAN) != nil {
		return empty, conflict
	}
	c, err := currentClient()
	if err != nil || c.Revision != p.Generation || generationDigest(clientRoot, c.Revision) != p.Digest {
		return empty, conflict
	}
	tables, err := command(nil, nft, "list", "tables")
	if err != nil || hasTable(tables, guardTable) {
		return empty, stale
	}
	policy := bootPolicy{a.LAN, c.Profile.Selected}
	if err = policy.commit(GuardPath); err != nil {
		return empty, err
	}
	if state, e := policy.restore(a, tables, true); e != nil || state != "waiting" {
		return empty, stale
	}
	return p.report(a, false), nil
}

func (p startupPolicy) canCancel() bool {
	if !p.Strict {
		return true
	}
	policy, err := readPolicy(GuardPath)
	return err == nil && p.matchesGuard(policy)
}

func (p startupPolicy) matchesGuard(policy bootPolicy) bool {
	c, err := currentClient()
	return err == nil && policy.valid() && policy.LAN == p.Ports.LAN &&
		c.Revision == p.Generation && generationDigest(clientRoot, c.Revision) == p.Digest &&
		policy.Client == c.Profile.Selected
}

func resetInvalid(a roles.Resolver, keepHold bool) (startupReport, error) {
	c, err := currentClient()
	if err != nil {
		return startupReport{}, err
	}
	cs := c.status(a)
	safe := cs.KillSwitch != "unknown" && (c.Profile.Selected.Mode != "kill" || cs.guard.present())
	if keepHold {
		// With no strict client to reconstruct, quarantine stays in the
		// kernel until an independently authorized, controlled reboot.
		policy, e := readPolicy(GuardPath)
		tables, t := command(nil, nft, "list", "tables")
		safe = c.Profile.Selected.Mode != "kill" && e == nil && policy == (bootPolicy{}) &&
			t == nil && !hasTable(tables, guardTable) && checkHold(a.LAN) == nil
	}
	p, err := retireInvalid(StartupPath, safe)
	if err != nil {
		return startupReport{}, err
	}
	r := p.report(a, false)
	if keepHold {
		r.Reason = "quarantine_until_reboot"
	}
	return r, nil
}

func startupChange(args []string, a roles.Resolver) (startupReport, error) {
	var empty startupReport
	lock, e := lockGuard(true)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	if args[0] == "reset-invalid" && (len(args) == 1 || len(args) == 2 && args[1] == "keep-hold") {
		return resetInvalid(a, len(args) == 2)
	}
	p, e := readStartup(StartupPath)
	if e != nil {
		return empty, errors.New("vpn_startup_record_invalid")
	}
	if len(args) == 1 && args[0] == "restore" {
		return p.report(a, true), nil
	}
	if len(args) < 2 || args[1] != p.revision() {
		return empty, conflict
	}
	switch {
	case len(args) == 3 && (args[0] == "client-auto" || args[0] == "server-auto"):
		p, e = confirmStartup(p, strings.TrimSuffix(args[0], "-auto"), args[2], a)
	case len(args) == 2 && args[0] == "repair-guard":
		return p.repairGuard(a)
	case len(args) == 2 && args[0] == "cancel" && p.Role != "" && p.canCancel():
		p, e = (startupPolicy{}).save(StartupPath, p)
	default:
		return empty, invalid
	}
	if e != nil {
		return empty, e
	}
	return p.report(a, false), nil
}

type maintenance func(func() error) error

// Each retry takes fresh locks and rereads the grant. Never sleep while
// holding the installer, WAN, or guard lock.
func restoreStartup(a roles.Resolver, stable maintenance, sleep func(time.Duration)) startupReport {
	var r startupReport
	for i, delay := range []time.Duration{0, time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second} {
		if delay > 0 {
			sleep(delay)
		}
		r = startupReport{}
		err := stable(func() error {
			var e error
			r, e = startupChange([]string{"restore"}, a)
			return e
		})
		r.Attempts = i + 1
		if err != nil {
			r.Reason = "network_or_policy_unavailable"
		}
		if r.Reason == "" {
			break
		}
	}
	return r
}

// Startup is a local root control, never a panel or import request.
func Startup(args []string, out io.Writer, a roles.Resolver, stable maintenance) error {
	if os.Geteuid() != 0 {
		return errors.New("root_required")
	}
	if len(args) < 1 || len(args) > 3 {
		return invalid
	}
	enc := json.NewEncoder(out)
	if len(args) == 1 && args[0] != "reset-invalid" {
		switch args[0] {
		case "status":
			p, e := readStartup(StartupPath)
			if e != nil {
				return errors.New("vpn_startup_record_invalid")
			}
			return enc.Encode(p.report(a, false))
		case "restore":
			r := restoreStartup(a, stable, time.Sleep)
			if e := enc.Encode(r); e != nil {
				return e
			}
			if r.Reason != "" {
				return errors.New("vpn_startup_incomplete")
			}
			return nil
		default:
			return invalid
		}
	}
	return stable(func() error {
		r, e := startupChange(args, a)
		if e != nil {
			return e
		}
		return enc.Encode(r)
	})
}

// Only recover an entirely missing set of edge permits on an otherwise
// exact owned device. Never overwrite partial grants or recreate a link.
func matchEdgeCount(actual, expected int, edgeLost bool) bool {
	if edgeLost {
		return actual == 0
	}
	return actual == expected
}

func (p startupPolicy) repairRuntime(a roles.Resolver, c clientState, s state, cs ClientStatus, ss Status) bool {
	var rules string
	var count int
	switch {
	case p.Role == "client" && cs.Stale && !ss.Stale && !ss.Active:
		if p.Generation != c.Revision || generationDigest(clientRoot, c.Revision) != p.Digest || c.checkClientScope(a, true) != nil {
			return false
		}
		var repair clientRepair
		current := c.inspectRuntime(a, &repair)
		resolver, e := c.Profile.resolveDNS(p.Resolver)
		if !current.Active || e != nil || current.Resolver != resolver || p.Strict != (c.Profile.Selected.Mode == "kill") || !p.Strict && current.KillSwitch != "off" {
			return false
		}
		if !c.endpointReady(a) {
			return false
		}
		if c.closeGuard(a) != nil {
			return false
		}
		for _, args := range repair.missing {
			if _, e := command(nil, ip, args...); e != nil {
				return false
			}
		}
		if repair.edgeMissing {
			rules, count = c.rules(a, resolver), 2*len(c.families())
		}
	case p.Role == "server" && ss.Stale && !cs.Stale && !cs.Active && cs.KillSwitch == "off":
		if p.Generation != s.Revision || generationDigest(root, s.Revision) != p.Digest || !s.inspectRuntime(true).Active || s.checkTargets(a) != nil || !serverRulesCompatible() {
			return false
		}
		rules, count = s.rules(a), 1+2*len(s.Peers)
	default:
		return false
	}
	var permits []string
	for _, line := range strings.Split(rules, "\n") {
		if strings.HasPrefix(line, "insert rule inet "+edge+" ") {
			permits = append(permits, line)
		}
	}
	if len(permits) != count || count > 0 && batch(strings.Join(permits, "\n")+"\n") != nil {
		return false
	}
	if p.Strict {
		var remaining clientRepair
		closed := c.inspectRuntime(a, &remaining)
		dev, e := net.InterfaceByName(clientName)
		if e != nil || !closed.Active || closed.guard.index != 0 || remaining.edgeMissing || len(remaining.missing) != 0 || !owns(clientName, c.tag()) {
			return false
		}
		if _, e = c.setGuard(a, closed.guard, dev.Index); e != nil {
			return false
		}
	}
	return true
}
