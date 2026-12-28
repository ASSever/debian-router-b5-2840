package main

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

var proxySelection = regexp.MustCompile("^(initial|generation-[0-9]{1,20})$")
var zapSelection = regexp.MustCompile("^profile[.][a-zA-Z0-9]{8}$")

func serviceTarget(kind, name string) (string, error) {
	switch kind {
	case "proxy":
		if proxySelection.MatchString(name) {
			return name, nil
		}
	case "zapret":
		if zapSelection.MatchString(name) {
			return filepath.Join(zapDir, name), nil
		}
	case "vpn", "vpn-client":
		if privilegedagent.ValidRestoreID(name) {
			return name, nil
		}
	}
	return "", os.ErrInvalid
}

func readServiceLink(kind string) (serviceValue, error) {
	var v serviceValue
	path := servicePath(kind)
	dir := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || resolved != dir {
		return v, os.ErrPermission
	}
	d, err := os.Lstat(dir)
	if err != nil || !d.IsDir() || d.Mode().Perm()&0022 != 0 || d.Sys().(*syscall.Stat_t).Uid != 0 {
		return v, os.ErrPermission
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return v, os.ErrPermission
	}
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Uid != 0 || stat.Nlink != 1 {
		return v, os.ErrPermission
	}
	target, err := os.Readlink(path)
	if err != nil {
		return v, err
	}
	want, err := serviceTarget(kind, filepath.Base(target))
	if err != nil || want != target {
		return v, os.ErrPermission
	}
	return serviceValue{Exists: true, GID: int(stat.Gid), Link: target}, nil
}

// Hash both pinned generations, including their access metadata. Only
// identifiers and the private dependency digest enter the undo image.
func checkGeneration(ctx context.Context, kind, link string) (string, error) {
	return fingerprintGeneration(ctx, kind, link, true)
}
func fingerprintGeneration(ctx context.Context, kind, link string, validate bool) (string, error) {
	name := filepath.Base(link)
	want, err := serviceTarget(kind, name)
	if err != nil || want != link {
		return "", os.ErrInvalid
	}
	root, err := os.OpenRoot(filepath.Dir(servicePath(kind)))
	if err != nil {
		return "", err
	}
	defer root.Close()
	files := []string{name}
	switch kind {
	case "proxy":
		files = []string{name + "/config.json"}
		if name != "initial" {
			files = append(files, name+"/profile.json")
		}
	case "zapret":
		files = []string{name + "/profile", name + "/exclude-hosts.txt"}
	}
	var blobs [][]byte
	var proof []any
	for _, file := range files {
		if parent := filepath.Dir(file); parent != "." {
			info, e := root.Lstat(parent)
			if e != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
				return "", os.ErrPermission
			}
		}
		f, e := root.Lstat(file)
		if e != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0022 != 0 || kind != "zapret" && f.Mode() != 0600 {
			return "", os.ErrPermission
		}
		stat := f.Sys().(*syscall.Stat_t)
		if stat.Uid != 0 || stat.Nlink != 1 {
			return "", os.ErrPermission
		}
		raw, e := privilegedagent.ReadBackupFile(root, file, privilegedagent.MaxBackupConfigBytes)
		if e != nil {
			return "", e
		}
		proof = append(proof, file, stat.Gid, f.Mode(), digestJSON(raw))
		blobs = append(blobs, raw)
	}
	switch kind {
	case "proxy":
		if validate {
			err = proxy.CheckOfflineGeneration(ctx, name)
		}
	case "zapret":
		err = privilegedagent.CheckZapretGeneration(blobs[0], blobs[1])
	}
	return digestJSON(proof), err
}

func (s *serviceImage) planLink(ctx context.Context, kind, name string) error {
	p := servicePart{Kind: kind}
	var err error
	p.Before, err = readServiceLink(kind)
	if err != nil {
		return err
	}
	p.After = p.Before
	p.After.Link, err = serviceTarget(kind, name)
	if err != nil || p.Before.Link == p.After.Link {
		return os.ErrInvalid
	}
	a, err := checkGeneration(ctx, kind, p.Before.Link)
	if err != nil {
		return err
	}
	b, err := checkGeneration(ctx, kind, p.After.Link)
	if err != nil {
		return err
	}
	if kind == "vpn" || kind == "vpn-client" {
		if err = vpn.CheckOfflinePair(kind == "vpn-client", p.Before.Link, p.After.Link); err != nil {
			return err
		}
	}
	p.Dependency = a + b
	s.Parts = append(s.Parts, p)
	return nil
}
