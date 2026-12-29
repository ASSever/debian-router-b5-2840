package vpn

import (
	"encoding/json"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"strings"
)

type Panel struct {
	Server Status       `json:"server"`
	Client ClientStatus `json:"client"`
}

// Only the CLI can touch live networking, supply keys or import a tunnel.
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

func RunPanel(r Request, a roles.Resolver) (*Panel, []byte, string) {
	if !ValidPanelRequest(r) {
		return nil, nil, "vpn_invalid"
	}
	data, err := Execute(r, a)
	if err != nil {
		switch err {
		case stale, conflict:
			return nil, nil, "vpn_changed"
		case invalid:
			return nil, nil, "vpn_invalid"
		}
		return nil, nil, "vpn_unavailable"
	}
	if r.Action == "export" || r.Action == "qr" {
		return nil, data, ""
	}
	var panel Panel
	client, err := Execute(Request{Action: "client-status"}, a)
	if err != nil || json.Unmarshal(data, &panel.Server) != nil || json.Unmarshal(client, &panel.Client) != nil {
		return nil, nil, "vpn_unavailable"
	}
	return &panel, nil, ""
}
