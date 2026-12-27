package privilegedagent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

var errNetworkChanged = errors.New("network backup source changed or unsafe")

// IsNetworkBackup does not grant write access to the restore worker.
func IsNetworkBackup(name string) bool {
	base, ok := strings.CutPrefix(name, network.ProfileDirectory)
	return ok && network.ProfileName(base)
}

func validateLiveBackup(ctx context.Context, configs []BackupConfig) error {
	files, err := networkInputs(configs)
	if err != nil {
		return err
	}
	if err := network.ValidateProfileSet(files, true); err != nil {
		return err
	}
	return network.CheckSelectedProfiles(ctx, files)
}

func ValidateNetworkBackup(configs []BackupConfig) error {
	files, err := networkInputs(configs)
	if err != nil {
		return err
	}
	return network.ValidateProfileSet(files, false)
}

func networkInputs(configs []BackupConfig) (map[string][]byte, error) {
	files := make(map[string][]byte, len(configs))
	for _, c := range configs {
		if _, exists := files[c.Name]; exists {
			return nil, errNetworkChanged
		}
		files[c.Name] = c.Data
	}
	return files, nil
}

type networkEntry struct {
	info os.FileInfo
	data []byte
}
type networkScan map[string]networkEntry

func (s networkScan) names() []string {
	var names []string
	for name, entry := range s {
		if entry.info.Mode().IsRegular() {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func (s networkScan) same(other networkScan) bool {
	return maps.EqualFunc(s, other, func(a, b networkEntry) bool { return sameBackupFile(a.info, b.info) && bytes.Equal(a.data, b.data) })
}

// Scan the reserved namespaces, including lower-priority drop-in paths.
// Nothing in another directory is promoted to a project-owned file.
func scanNetwork(root *os.Root) (networkScan, error) {
	result := networkScan{}
	for _, prefix := range []string{"etc", "run", "usr/local/lib", "usr/lib"} {
		dir := prefix + "/systemd/network"
		entries, err := result.list(root, dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			name, drop := strings.CutSuffix(e.Name(), ".d")
			family := strings.HasPrefix(name, "19-router-lan") || strings.HasPrefix(name, "09-router-wan")
			if !family && !network.ProfileName(name) && !(drop && (name == "network" || name == "netdev")) {
				continue
			}
			full := dir + "/" + e.Name()
			if drop {
				children, err := result.list(root, full)
				if err != nil {
					return nil, err
				}
				for _, child := range children {
					if err := result.add(root, full+"/"+child.Name()); err != nil {
						return nil, err
					}
				}
				continue
			}
			if err := result.add(root, full); err != nil {
				return nil, err
			}
		}
	}
	return result, nil
}

func (s networkScan) list(root *os.Root, dir string) ([]os.DirEntry, error) {
	for cur := dir; cur != "."; cur = path.Dir(cur) {
		info, err := root.Lstat(cur)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || !rootOwned(info) || info.Mode().Perm()&0022 != 0 {
			return nil, errNetworkChanged
		}
		if cur == dir {
			s[cur] = networkEntry{info: info}
		}
	}
	f, err := root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(513)
	if len(entries) > 512 || err != nil && !errors.Is(err, io.EOF) {
		return nil, errNetworkChanged
	}
	return entries, nil
}

func (s networkScan) add(root *os.Root, name string) error {
	if !IsNetworkBackup(name) || len(s) >= 96 {
		return errNetworkChanged
	}
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || !singleRootFile(info) || info.Size() > 64<<10 ||
		(info.Mode().Perm() != 0644 && info.Mode().Perm() != 0600) || info.Mode() & ^os.ModePerm != 0 {
		return errNetworkChanged
	}
	data, err := ReadBackupFile(root, name, 64<<10)
	if err != nil {
		return err
	}
	s[name] = networkEntry{info, data}
	return nil
}
