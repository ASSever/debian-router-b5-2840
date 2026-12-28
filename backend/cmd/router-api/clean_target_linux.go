package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"os"
	"reflect"
	"slices"
	"strings"
)

// This separate local action is the only one that returns device IDs.
// The operator must compare the offered pair with the physical labels.
func cleanPortOptions() error {
	return withConfigurationOwners(false, true, func(_ *network.NetworkTransaction) error {
		ports, err := network.FoundationPorts()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(ports)
	})
}

// A fresh installation can have independent management but no managed
// LAN yet. Never treat an invalid or unreadable profile as a fresh target.
func cleanTargetBase(ctx context.Context, db *sql.DB, m *network.StaticWANManager) (configurationBase, roles.Resolver, error) {
	var empty configurationBase
	names, err := roles.Runtime()
	if err != nil {
		return empty, names, err
	}
	if _, err := os.Lstat(network.LANProfilePath); !errors.Is(err, os.ErrNotExist) {
		base, _, err := lockedFileBase(ctx, m)
		return base, names, err
	}
	read := func() ([]agent.BackupConfig, error) {
		files, err := agent.ReadUnconfiguredTarget(ctx)
		if err != nil {
			return nil, err
		}
		files, err = withAPIReferences(files)
		slices.SortFunc(files, func(a, b agent.BackupConfig) int { return strings.Compare(a.Name, b.Name) })
		return files, err
	}
	first, err := readPanelSource(ctx, db)
	if err != nil {
		return empty, names, err
	}
	a, err := read()
	if err != nil {
		return empty, names, err
	}
	b, err := read()
	if err != nil || !reflect.DeepEqual(a, b) {
		return empty, names, errCoordBusy
	}
	last, err := readPanelSource(ctx, db)
	if err != nil || !reflect.DeepEqual(first, last) {
		return empty, names, errCoordBusy
	}
	if _, err := os.Lstat(network.LANProfilePath); !errors.Is(err, os.ErrNotExist) {
		return empty, names, errCoordBusy
	}
	public, err := publicFiles(a)
	if err != nil {
		return empty, names, err
	}
	f := configurationFiles{}
	for _, cfg := range public {
		f[cfg.Name] = cfg.Data
	}
	if r, err := roles.ParseSnapshot(f["reference/roles.json"]); err != nil || r != names {
		return empty, names, errCoordBusy
	}
	doc, err := completeConfiguration(portable.Empty(), f, names, first)
	return configurationBase{document: doc}, names, err
}
