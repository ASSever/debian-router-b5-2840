package privilegedagent

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"os/exec"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

func watchVPNStartup(ctx context.Context, refresh <-chan struct{}) {
	// RecoverLAN may already have published a refresh for the initial boot.
	select {
	case <-refresh:
	default:
	}
	for ctx.Err() == nil {
		waiting := vpn.StartupPending() && restoreVPNStartup(ctx)
		waitVPNRefresh(ctx, refresh, waiting)
	}
}

func waitVPNRefresh(ctx context.Context, refresh <-chan struct{}, waiting bool) {
	for {
		var poll <-chan time.Time
		if waiting && vpn.StartupPending() {
			poll = time.After(5 * time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-refresh:
			return
		case <-poll:
			if vpn.StartupNetworkReady() {
				return
			}
		}
	}
}

// Run outside early network initialization and keep the agent socket
// available even when the WAN or a private generation is absent.
func restoreVPNStartup(ctx context.Context) bool {
	exe, e := os.Executable()
	if e != nil {
		log.Print("WireGuard startup: executable unavailable")
		return false
	}
	task, cancel := context.WithTimeout(ctx, 115*time.Second)
	defer cancel()
	args := []string{"--system", "--quiet", "--pipe", "--wait", "--collect",
		"-p", "Type=exec", "-p", "RuntimeMaxSec=105s", "-p", "UMask=0077", "-p", "LimitCORE=0",
		"-p", "NoNewPrivileges=yes", "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes",
		"-p", "PrivateTmp=yes", "-p", "CapabilityBoundingSet=CAP_NET_ADMIN",
		"-p", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6",
		"-p", "ReadWritePaths=/var/lib/debian-router-agent /run/lock",
		"--", exe, "vpn-startup", "restore"}
	data, err := exec.CommandContext(task, "/usr/bin/systemd-run", args...).Output()
	var result struct {
		Reason   string
		Attempts int
	}
	if json.Unmarshal(data, &result) != nil {
		log.Print("WireGuard startup: worker unavailable")
	} else if err != nil || result.Reason != "" {
		log.Printf("WireGuard startup: %s after %d attempts", result.Reason, result.Attempts)
	} else {
		log.Printf("WireGuard startup: reconciled in %d attempts", result.Attempts)
	}
	switch result.Reason {
	case "wan_unavailable", "lan_unavailable", "wan_route_unavailable", "wan_or_peer_route_unavailable":
		return true
	}
	return false
}
