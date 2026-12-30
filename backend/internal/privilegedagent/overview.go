package privilegedagent

import (
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

// TunnelObservation projects only operational flags. Never copy a VPN panel,
// profile, key or peer list into an overview response.
type TunnelObservation struct {
	At    time.Time `json:"at"`
	State string    `json:"state"`
	Guard string    `json:"guard"`
}

func summarizeTunnel(p *vpn.Panel) *TunnelObservation {
	if p == nil || p.ObservedAt.IsZero() {
		return nil
	}
	result := &TunnelObservation{At: p.ObservedAt, State: "off", Guard: "unknown"}
	switch {
	case p.Client.Stale || p.Server.Stale:
		result.State = "unknown"
	case p.Client.Active && p.Server.Active:
		result.State = "both_active"
	case p.Client.Active:
		result.State = "client_active"
	case p.Server.Active:
		result.State = "server_active"
	}
	switch p.Client.KillSwitch {
	case "blocked":
		result.Guard = "blocked"
	case "off", "tunnel_only":
		if !p.Client.Stale {
			result.Guard = p.Client.KillSwitch
		}
	}
	return result
}

// The existing read-only worker owns the privileged kernel inspection.
// At most one may outlive the snapshot deadline, with no queued retries.
var overviewWorker = make(chan struct{}, 1)

func observeTunnel() <-chan *TunnelObservation {
	out := make(chan *TunnelObservation, 1)
	select {
	case overviewWorker <- struct{}{}:
		go func() {
			defer func() { <-overviewWorker }()
			r := handleVPN(Request{Operation: "vpn-panel", VPN: &vpn.Request{Action: "status"}})
			if r.Error != "" {
				out <- nil
				return
			}
			out <- summarizeTunnel(r.VPN)
		}()
	default:
		out <- nil
	}
	return out
}
