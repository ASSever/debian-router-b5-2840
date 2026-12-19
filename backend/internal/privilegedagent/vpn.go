package privilegedagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

func validVPN(r Request) bool {
	return r.VPN != nil && r == (Request{Operation: "vpn-panel", VPN: r.VPN}) && vpn.ValidPanelRequest(*r.VPN)
}
func handleVPN(r Request) Response {
	if !validVPN(r) {
		return Response{Error: "vpn_invalid"}
	}
	exe, err := os.Executable()
	if err != nil {
		return Response{Error: "vpn_unavailable"}
	}
	args := []string{"--system", "--quiet", "--pipe", "--wait", "--collect", "-p", "Type=exec", "-p", "RuntimeMaxSec=12s", "-p", "NoNewPrivileges=yes", "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes", "-p", "PrivateTmp=yes", "-p", "LimitCORE=0", "-p", "CapabilityBoundingSet=CAP_NET_ADMIN", "-p", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6"}
	switch r.VPN.Action {
	case "configure", "add", "revoke":
		args = append(args, "-p", "ReadWritePaths=/var/lib/debian-router-agent")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", append(args, "--", exe, "vpn-worker")...)
	body, _ := json.Marshal(r)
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
	panel, secret, code := vpn.RunPanel(*r.VPN, a)
	return json.NewEncoder(out).Encode(Response{VPN: panel, VPNSecret: &secret, Error: code})
}
