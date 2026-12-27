package privilegedagent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func projectionScan(root *os.Root) (networkScan, error) {
	files, err := scanNetwork(root)
	if err != nil {
		return nil, err
	}
	const state = "var/lib/debian-router-agent/"
	for _, name := range []string{"etc/debian-router-roles.json", state + "network-transaction.json", state + "lan-dns-settings.json", state + "firewall.json", state + "firewall-rules.json", state + "routing.json", state + "pppoe-active/options", state + "lan-dnsmasq.conf", state + "lan-nftables.conf", state + "firewall.nft", state + "installed-routes-4.json", state + "installed-routes-6.json"} {
		data, err := ReadBackupFile(root, name, 1<<20)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		info, err := root.Lstat(name)
		if err != nil || !singleRootFile(info) || info.Mode().Perm()&0022 != 0 {
			return nil, errNetworkChanged
		}
		files[name] = networkEntry{info, data}
	}
	return files, nil
}

// Bracket runtime observations by two independent reads, including absent
// entries and inode identity. Never send source files or a password hash.
func stableProjection(scan func() (networkScan, error), inspect func(map[string][]byte) (network.ConfirmedNetwork, error)) (*network.ConfirmedNetwork, error) {
	before, err := scan()
	if err != nil {
		return nil, err
	}
	inputs := map[string][]byte{}
	for _, name := range before.names() {
		inputs[name] = before[name].data
	}
	if raw, ok := inputs["etc/debian-router-roles.json"]; ok {
		inputs["reference/roles.json"] = raw
	}
	result, err := inspect(inputs)
	if err != nil {
		return nil, err
	}
	after, err := scan()
	if err != nil || !before.same(after) {
		return nil, errNetworkChanged
	}
	stable := result
	stable.Observed = network.NetworkObservation{}
	data, err := json.Marshal(stable)
	if err != nil {
		return nil, err
	}
	result.Generation = fmt.Sprintf("%x", sha256.Sum256(data))
	return &result, nil
}

// Refuse overlapping work instead of holding a queue of shared locks
// ahead of a network writer or an installation.
var projectionSlot = make(chan struct{}, 1)

func networkProjection(m *network.StaticWANManager) Response {
	select {
	case projectionSlot <- struct{}{}:
		defer func() { <-projectionSlot }()
	default:
		return Response{Error: "network_busy"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var result *network.ConfirmedNetwork
	err := m.WithProjection(func() error {
		root, err := os.OpenRoot("/")
		if err != nil {
			return err
		}
		defer root.Close()
		result, err = stableProjection(func() (networkScan, error) { return projectionScan(root) }, func(files map[string][]byte) (network.ConfirmedNetwork, error) {
			return m.InspectProjection(ctx, files)
		})
		return err
	})
	if errors.Is(err, network.ErrStaticWANPending) {
		return Response{Error: "network_pending"}
	}
	if err != nil {
		return Response{Error: "network_source_unavailable"}
	}
	return Response{Status: "ok", ConfirmedNetwork: result}
}
