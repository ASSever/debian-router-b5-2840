package desiredstate

import (
	"errors"
	"io/fs"
	"os"
	"regexp"
	"strings"
)

// LegacyFiles reads only the known offline inputs. Secret resources and
// overrides are presence markers. Their contents never enter the legacy map.
func LegacyFiles(root *os.Root) (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, name := range []string{wanProfile, lanProfile, proxySource, pppoeOptions, "etc/systemd/network/09-router-wan.network", "etc/debian-router-roles.json"} {
		info, err := offlineStat(root, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("invalid offline file")
		}
		if name == "etc/debian-router-roles.json" {
			data, err := readProfile(root, name)
			if err != nil {
				return nil, err
			}
			files["reference/roles.json"] = data
			continue
		}
		files[name] = nil
		if name == wanProfile || name == lanProfile {
			data, err := readProfile(root, name)
			if err != nil {
				return nil, err
			}
			files[name] = data
		}
	}
	for _, name := range []string{wanProfile, lanProfile} {
		for _, prefix := range []string{"etc", "run", "usr/local/lib", "usr/lib"} {
			dir := prefix + strings.TrimPrefix(name, "etc") + ".d"
			info, err := offlineStat(root, dir)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil || !info.IsDir() {
				return nil, errors.New("invalid offline override")
			}
			files[name+".d"] = nil
		}
	}
	if err := legacyGeneration(root, files); err != nil {
		return nil, err
	}
	return files, nil
}

func offlineStat(root *os.Root, name string) (fs.FileInfo, error) {
	for i := range name {
		if name[i] != '/' {
			continue
		}
		info, err := root.Lstat(name[:i])
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, errors.New("not an offline directory")
		}
	}
	return root.Lstat(name)
}

var legacyProxyTarget = regexp.MustCompile(`^(initial|generation-[0-9]+)$`)

// A copied active directory and the project's relative generation link are
// both legitimate. Never follow the link itself or read the proxy settings.
func legacyGeneration(root *os.Root, files map[string][]byte) error {
	const base = "var/lib/debian-router-agent/proxy-routing/"
	const active = base + "active"
	entry, err := offlineStat(root, active)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	target := "active"
	linked := entry.Mode()&fs.ModeSymlink != 0
	if linked {
		target, err = root.Readlink(active)
		if err != nil || !legacyProxyTarget.MatchString(target) {
			return errors.New("unsafe proxy generation")
		}
	}
	cfg, err := offlineStat(root, base+target+"/config.json")
	if err != nil || !cfg.Mode().IsRegular() {
		return errors.New("incomplete proxy generation")
	}
	if linked {
		if next, err := root.Readlink(active); err != nil || next != target {
			return errors.New("proxy generation changed")
		}
	}
	files[active+"/config.json"] = nil
	return nil
}
