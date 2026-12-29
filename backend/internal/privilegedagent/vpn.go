package privilegedagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

func validVPN(r Request) bool {
	if r.VPN == nil || r != (Request{Operation: r.Operation, VPN: r.VPN}) {
		return false
	}
	switch r.Operation {
	case "vpn-panel":
		return vpn.ValidPanelRequest(*r.VPN)
	case "vpn-control":
		return vpn.ValidControl(*r.VPN)
	}
	return false
}
func handleVPN(r Request) Response {
	if !validVPN(r) {
		return Response{Error: "vpn_invalid"}
	}
	exe, err := os.Executable()
	if err != nil {
		return Response{Error: "vpn_unavailable"}
	}
	args := []string{"--system", "--quiet", "--pipe", "--wait", "--collect", "-p", "Type=exec", "-p", "NoNewPrivileges=yes", "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes", "-p", "PrivateTmp=yes", "-p", "LimitCORE=0", "-p", "CapabilityBoundingSet=CAP_NET_ADMIN", "-p", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6"}
	timeout := 15 * time.Second
	if r.Operation == "vpn-control" {
		// Signal the worker first. Let the current bounded command
		// finish and register its undo before owner-checked cleanup.
		args = append(args, "-p", "RuntimeMaxSec=24s", "-p", "TimeoutStopSec=18s", "-p", "KillMode=mixed")
		timeout = 45 * time.Second
	} else {
		args = append(args, "-p", "RuntimeMaxSec=12s")
	}
	switch {
	case r.Operation == "vpn-control":
		args = append(args, "-p", "UMask=0077", "-p", "ReadWritePaths=/var/lib/debian-router-agent /run/lock")
	case r.VPN.Action == "configure" || r.VPN.Action == "add" || r.VPN.Action == "revoke":
		args = append(args, "-p", "ReadWritePaths=/var/lib/debian-router-agent")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", append(args, "--", exe, "vpn-worker")...)
	body, _ := json.Marshal(r)
	defer clear(body)
	cmd.Stdin = bytes.NewReader(append(body, '\n'))
	out, e := cmd.Output()
	var resp Response
	if e != nil || json.Unmarshal(out, &resp) != nil {
		return Response{Error: "vpn_unavailable"}
	}
	return resp
}

func VPNWorker(in io.Reader, out io.Writer, a roles.Resolver) error {
	if os.Geteuid() != 0 {
		return errors.New("root_required")
	}
	r, e := decodeRequest(in)
	if e != nil || !validVPN(r) {
		return errors.New("invalid_request")
	}
	manager, err := network.NewStaticWANManager()
	if err != nil {
		return errors.New("vpn_unavailable")
	}
	stable := manager.WithSystemMaintenance
	if r.Operation == "vpn-control" && r.VPN.Stops() {
		stable = manager.WithVPNStop
	}
	// Retry only a busy file lock before admission. Never replay a
	// callback, including on an ambiguous or interrupted write.
	admit := func(f func() error) error {
		entered := false
		for attempt := 0; ; attempt++ {
			err := stable(func() error { entered = true; return f() })
			if entered || attempt >= 5 || !errors.Is(err, syscall.EWOULDBLOCK) {
				return err
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if r.Operation == "vpn-control" {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
		defer cancel()
		panel, code := vpn.RunControl(ctx, *r.VPN, a, admit)
		return json.NewEncoder(out).Encode(Response{VPN: panel, Error: code})
	}
	panel, secret, code := vpn.RunPanel(*r.VPN, a, admit)
	return json.NewEncoder(out).Encode(Response{VPN: panel, VPNSecret: &secret, Error: code})
}
