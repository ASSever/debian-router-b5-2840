package vpn

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

type Panel struct {
	Server      Status        `json:"server"`
	Client      ClientStatus  `json:"client"`
	Startup     startupReport `json:"startup"`
	Revision    string        `json:"revision"`
	ObservedAt  time.Time     `json:"observed_at"`
	Restricted  bool          `json:"restricted"`
	BlockReason string        `json:"block_reason,omitempty"`
}

// The original server editor cannot activate a tunnel or supply keys.
// Live operations have a separate, revision-bound worker contract.
func ValidPanelRequest(r Request) bool {
	if r == (Request{Action: "status"}) {
		return true
	}
	if r.Secret != "" || r.Config != "" || r.Selection != nil || r.PSKAction != "" || r.PSK != "" || r.Resolver != "" || r.ConfirmDirect {
		return false
	}
	rev := strings.TrimSuffix(r.Revision, "-active")
	if !id.MatchString(rev) && r.Revision != "initial" {
		return false
	}
	if r.Action == "export" || r.Action == "qr" {
		return r.Confirm && r.Peer == nil && r.Server == nil && nameRE.MatchString(r.Name)
	}
	if rev != r.Revision || r.Confirm {
		return false
	}
	switch r.Action {
	case "configure":
		return r.Server != nil && r.Server.valid() && r.Peer == nil && r.Name == ""
	case "add":
		p := r.Peer
		return r.Server == nil && r.Name == "" && p != nil && p.Public == "" && nameRE.MatchString(p.Name) && ipv4(p.Target) && ipv4(p.Allowed.Addr()) && p.Allowed.Bits() == 32 && (p.Zone == "wan" || p.Zone == "lan")
	case "revoke":
		return r.Server == nil && r.Peer == nil && nameRE.MatchString(r.Name)
	}
	return false
}

func RunPanel(r Request, a roles.Resolver, stable maintenance) (*Panel, []byte, string) {
	if !ValidPanelRequest(r) {
		return nil, nil, "vpn_invalid"
	}
	if r.Action == "configure" || r.Action == "add" || r.Action == "revoke" {
		var panel *Panel
		code := "vpn_changed"
		err := stable(func() error {
			if restricted() {
				code = "vpn_restricted"
				return conflict
			}
			s, e := current(root)
			if e != nil || s.status().Active {
				return conflict
			}
			if _, e = executeLocked(context.Background(), r, a); e != nil {
				code = panelError(e)
				return e
			}
			panel, e = observe(a)
			code = panelError(e)
			return e
		})
		if err != nil {
			return nil, nil, code
		}
		return panel, nil, ""
	}
	lock, err := installLock()
	if err != nil {
		return nil, nil, panelError(err)
	}
	defer lock.Close()
	if r.Action != "status" {
		data, err := executeLocked(context.Background(), r, a)
		if err != nil {
			return nil, nil, panelError(err)
		}
		return nil, data, ""
	}
	panel, err := observe(a)
	return panel, nil, panelError(err)
}

func panelError(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, conflict), errors.Is(err, stale):
		return "vpn_changed"
	case errors.Is(err, invalid):
		return "vpn_invalid"
	default:
		return "vpn_unavailable"
	}
}
