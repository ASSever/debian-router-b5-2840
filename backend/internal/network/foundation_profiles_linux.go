package network

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
)

// A linked profile names an owner, never a caller-supplied path. Distinguish
// absence from an existing empty hosts file when undoing the first write.
type linkedProfile struct {
	Owner         string
	Before, After []byte
	Present       bool
	Access        profileAccess
}

func (m *StaticWANManager) linkedPath(owner string) string {
	switch owner {
	case "reservations":
		return m.reservationPath()
	case "dns":
		return m.dnsSettingsPath()
	case "igd":
		return m.igdPath()
	case "firewall":
		return m.firewallRulesPath()
	case "routing":
		return m.routingPath()
	}
	return ""
}

func (f Foundation) restartLAN() bool {
	return slices.ContainsFunc(f.Profiles, func(p linkedProfile) bool { return p.Owner == "dns" || p.Owner == "reservations" })
}

func sameLinkedOwners(a, b ConfirmedNetwork) bool {
	return reflect.DeepEqual(a.IGD, b.IGD) && reflect.DeepEqual(a.LAN.DHCP, b.LAN.DHCP) && slices.Equal(a.Reservations, b.Reservations) && reflect.DeepEqual(a.DNS, b.DNS) && reflect.DeepEqual(a.Rules, b.Rules) && reflect.DeepEqual(a.Routing, b.Routing)
}

// The CLI and the recovery unit must run the same installed agent for
// delegated lease reads and resolver workers. Never execute the API as agent.
func NewFoundationManager() (*StaticWANManager, error) {
	m, err := NewStaticWANManager()
	if err != nil {
		return nil, err
	}
	m.executable = filepath.Join(filepath.Dir(m.executable), "router-agent")
	st, err := os.Lstat(m.executable)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, ErrFoundation
	}
	return m, nil
}

func (m *StaticWANManager) captureLinked(f *Foundation, c, next ConfirmedNetwork) error {
	group, err := profileAgentGroup()
	if err != nil {
		return err
	}
	for _, pair := range []struct {
		name     string
		old, new any
	}{
		{"firewall", c.Rules, next.Rules},
		{"igd", c.IGD, next.IGD},
		{"routing", c.Routing, next.Routing},
		{"reservations", c.Reservations, next.Reservations},
		{"dns", c.DNS, next.DNS},
	} {
		if reflect.DeepEqual(pair.old, pair.new) {
			continue
		}
		if pair.name == "igd" && next.IGD == nil {
			return ErrFoundation
		}
		path := m.linkedPath(pair.name)
		data, exists, _, err := readStaticWANFile(path)
		if err != nil || len(data) > DNSWireLimit {
			return ErrFoundation
		}
		p := linkedProfile{Owner: pair.name, Before: data, Present: exists, Access: profileAccess{Group: group, Mode: 0600}}
		if exists {
			p.Access, err = profileFile(path, group, nil, false)
			if err != nil || !validHostsMode(p.Access.Mode) {
				return ErrFoundation
			}
		}
		if pair.name == "reservations" {
			if !exists || p.Access.Group != group {
				return ErrReservationsUnavailable
			}
			p.After = renderReservations(next.Reservations)
		} else {
			if p.Access.Mode != 0600 {
				return ErrFoundation
			}
			if p.After, err = json.Marshal(pair.new); err != nil {
				return err
			}
		}
		f.Profiles = append(f.Profiles, p)
	}
	return nil
}

// Accept a prefix of our own writes after interruption, but never
// overwrite a third state or follow a replaced path on retry.
func (m *StaticWANManager) linkedState(p linkedProfile, group uint32) (before, after bool, err error) {
	path := m.linkedPath(p.Owner)
	if path == "" || p.Access.Group != 0 && p.Access.Group != group || !validHostsMode(p.Access.Mode) {
		return false, false, ErrFoundation
	}
	raw, exists, _, err := readStaticWANFile(path)
	if err != nil {
		return false, false, err
	}
	if exists {
		if _, err = profileFile(path, group, &p.Access, false); err != nil {
			return false, false, err
		}
	}
	before = exists == p.Present && bytes.Equal(raw, p.Before)
	after = exists && bytes.Equal(raw, p.After)
	if !before && !after {
		return false, false, ErrFoundation
	}
	return before, after, nil
}

func (m *StaticWANManager) checkLinkedFiles(f Foundation, after bool) error {
	group, err := profileAgentGroup()
	if err != nil {
		return err
	}
	for _, p := range f.Profiles {
		old, next, err := m.linkedState(p, group)
		if err != nil || after && !next || !after && !old {
			return ErrFoundation
		}
	}
	return nil
}

func (m *StaticWANManager) installLinked(ctx context.Context, f Foundation, undo bool) error {
	group, err := profileAgentGroup()
	if err != nil {
		return err
	}
	profiles := slices.Clone(f.Profiles)
	if undo {
		slices.Reverse(profiles)
	}
	for _, p := range profiles {
		if _, _, err = m.linkedState(p, group); err != nil {
			return err
		}
	}
	// No new leases may be issued between the final check and publication.
	// During undo the old server has to be brought back even if the new
	// server failed to start, or is absent after reboot.
	if f.restartLAN() || f.changesLAN() {
		state, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=LoadState", "--value", lanDNSUnit)
		if err != nil {
			return err
		}
		if strings.TrimSpace(state) == "loaded" {
			if _, err = m.run(ctx, "/usr/bin/systemctl", "--system", "stop", lanDNSUnit); err != nil {
				return err
			}
			if err = m.waitLANUnitCollected(ctx, lanDNSUnit); err != nil {
				return err
			}
		}
	}
	if !undo {
		if err = m.checkLinkedFiles(f, false); err != nil {
			return err
		}
		if err = m.recheckLinkedBatch(ctx, f); err != nil {
			return err
		}
	}
	for _, p := range profiles {
		before, after, err := m.linkedState(p, group)
		if err != nil {
			return err
		}
		if undo && before || !undo && after {
			continue
		}
		path := m.linkedPath(p.Owner)
		if undo && !p.Present {
			err = removeRegularFile(path)
		} else {
			value := p.After
			if undo {
				value = p.Before
			}
			err = writeAtomicGroup(path, value, p.Access.Mode, int(p.Access.Group))
		}
		if err != nil {
			return err
		}
	}
	return m.checkLinkedFiles(f, !undo)
}
