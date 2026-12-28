package network

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The agent runs as root with its own group. Both the local executor and
// the independent recovery service normally create files as root:root.
// Record the original group even for profiles temporarily removed by the
// owner. A journal key never supplies a filesystem path.
func (m *StaticWANManager) profilePaths(lan *LANBridge, forwarding bool) map[string]string {
	paths := map[string]string{"wan": m.configPath, "lan": m.lanPath()}
	for name := range bridgeFiles(lan) {
		paths["bridge/"+name] = filepath.Join(filepath.Dir(m.configPath), name)
	}
	state := []string{"lan-dnsmasq.conf", "lan-nftables.conf"}
	if vlanPlan(lan) != nil {
		state = append(state, "lan-vlan-dnsmasq.conf")
	}
	if forwarding {
		state = append(state, "firewall.nft", "firewall.json", "installed-routes-4.json", "installed-routes-6.json", "ipv6-runtime.json", "pbr-runtime.json")
	}
	for _, name := range state {
		paths[name] = filepath.Join(filepath.Dir(m.statePath), name)
	}
	return paths
}

func profileAgentGroup() (uint32, error) {
	group, err := user.LookupGroup("debian-router-agent")
	if err != nil {
		return 0, err
	}
	gid, err := strconv.ParseUint(group.Gid, 10, 32)
	if err != nil || gid == 0 || gid >= 1<<32-1 {
		return 0, ErrFoundation
	}
	return uint32(gid), nil
}

func profileInfo(f *os.File, agent uint32) (profileAccess, error) {
	var access profileAccess
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky|0133) != 0 {
		return access, ErrFoundation
	}
	raw := st.Sys().(*syscall.Stat_t)
	if raw.Uid != 0 || raw.Nlink != 1 || raw.Gid != 0 && raw.Gid != agent {
		return access, ErrFoundation
	}
	// Do not discard extended ACLs or copy unreviewed attributes.
	if n, err := unix.Flistxattr(int(f.Fd()), nil); (err != nil && !errors.Is(err, unix.ENOTSUP)) || n > 0 {
		return access, ErrFoundation
	}
	return profileAccess{raw.Gid, st.Mode().Perm()}, nil
}

func profileFile(path string, agent uint32, want *profileAccess, repair bool) (profileAccess, error) {
	var zero profileAccess
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	got, err := profileInfo(f, agent)
	if err != nil {
		return zero, err
	}
	if want != nil && got != *want {
		if !sameProfileFile(f, path) {
			return zero, ErrFoundation
		}
		if !repair || want.Mode != got.Mode || want.Group != 0 && want.Group != agent {
			return zero, ErrFoundation
		}
		if err = f.Chown(-1, int(want.Group)); err != nil {
			return zero, err
		}
		if err = f.Sync(); err != nil {
			return zero, err
		}
		if got, err = profileInfo(f, agent); err != nil || got != *want {
			return zero, ErrFoundation
		}
	}
	if !sameProfileFile(f, path) {
		return zero, ErrFoundation
	}
	return got, nil
}

func sameProfileFile(f *os.File, path string) bool {
	named, err := os.Lstat(path)
	if err != nil {
		return false
	}
	opened, err := f.Stat()
	return err == nil && os.SameFile(opened, named)
}

// The owner rewrites generated files with fixed modes. Refuse an
// incompatible source before arming instead of finding it during undo.
func generatedMode(name string, mode os.FileMode) bool {
	switch name {
	case "wan", "lan":
		return mode&0600 == 0600
	}
	if strings.HasPrefix(name, "bridge/") {
		return mode == 0644
	}
	return mode == 0600
}

func (m *StaticWANManager) profileSnapshot(lan *LANBridge, forwarding bool) (map[string]profileAccess, error) {
	group, err := profileAgentGroup()
	if err != nil {
		return nil, err
	}
	meta := map[string]profileAccess{}
	for name, path := range m.profilePaths(lan, forwarding) {
		value, err := profileFile(path, group, nil, false)
		if errors.Is(err, os.ErrNotExist) && forwarding && (name == "installed-routes-4.json" || name == "installed-routes-6.json" || name == "ipv6-runtime.json" || name == "pbr-runtime.json") {
			continue
		}
		if err != nil || !generatedMode(name, value.Mode) {
			return nil, ErrFoundation
		}
		meta[name] = value
	}
	return meta, nil
}

func (m *StaticWANManager) matchProfileAccess(meta map[string]profileAccess, lan *LANBridge, forwarding, repair bool) error {
	group, err := profileAgentGroup()
	if err != nil {
		return err
	}
	for name, path := range m.profilePaths(lan, forwarding) {
		previous, recorded := meta[name]
		if !recorded {
			// Older images have no ownership data. For new bridge members
			// independently verify the mode and trusted group after generation.
			if len(meta) > 0 && (strings.HasPrefix(name, "bridge/") || name == "lan-vlan-dnsmasq.conf") {
				current, err := profileFile(path, group, nil, false)
				if err != nil || !generatedMode(name, current.Mode) {
					return ErrFoundation
				}
			}
			continue
		}
		if _, err = profileFile(path, group, &previous, repair); err != nil {
			// A direct-only policy has no alternate gateway slots. The routing
			// owner must remove its runtime file when the last one disappears.
			if name == "pbr-runtime.json" && errors.Is(err, os.ErrNotExist) {
				r, readErr := m.readRouting()
				if readErr == nil && !slices.ContainsFunc(r.Paths, func(p PathPolicy) bool { return p.Path == "alternate" }) {
					continue
				}
			}
			return err
		}
	}
	return nil
}

func (m *StaticWANManager) CheckFoundationAccess(f Foundation, after bool) error {
	lan := f.LAN
	if after {
		lan = f.NextLAN
	}
	return m.matchProfileAccess(f.Access, lan.Bridge, f.Forwarding, false)
}

// The terminal network journal is intentionally replaced on confirmation.
// A local root writer must preserve the agent group before the rename so
// that even a crash immediately after publication leaves a valid record.
func inheritJournalGroup(temp *os.File, path string) error {
	if os.Geteuid() != 0 || os.Getegid() != 0 || filepath.Base(path) != journalFile {
		return nil
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return ErrFoundation
	}
	st := info.Sys().(*syscall.Stat_t)
	if st.Uid != 0 || st.Nlink != 1 {
		return ErrFoundation
	}
	if st.Gid == 0 {
		return nil
	}
	agent, err := profileAgentGroup()
	if err != nil || agent != st.Gid {
		return ErrFoundation
	}
	return temp.Chown(-1, int(agent))
}

func (m *StaticWANManager) restoreRoleAccess(record roleChangeRecord) error {
	if len(record.Access) == 0 {
		return nil
	}
	return m.matchProfileAccess(record.Access, nil, false, true)
}
