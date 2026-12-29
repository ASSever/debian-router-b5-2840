package main

import (
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

type vpnGrant struct {
	Session                [32]byte
	Revision, Name, Format string
}
type vpnPermission struct {
	grant   vpnGrant
	expires time.Time
}
type vpnGrants struct {
	sync.Mutex
	items map[string]vpnPermission
}

func (g *vpnGrants) issue(now time.Time, grant vpnGrant) string {
	g.Lock()
	defer g.Unlock()
	if g.items == nil {
		g.items = make(map[string]vpnPermission)
	}
	for token, v := range g.items {
		if !now.Before(v.expires) || v.grant.Session == grant.Session {
			delete(g.items, token)
		}
	}
	if len(g.items) >= 64 {
		return ""
	}
	token := rand.Text()
	g.items[token] = vpnPermission{grant, now.Add(30 * time.Second)}
	return token
}
func (g *vpnGrants) consume(now time.Time, token string, grant vpnGrant) bool {
	g.Lock()
	defer g.Unlock()
	v, ok := g.items[token]
	delete(g.items, token)
	return ok && now.Before(v.expires) && v.grant == grant
}

type vpnForm struct {
	Revision string      `json:"revision"`
	Name     string      `json:"name,omitempty"`
	Server   *vpn.Server `json:"server,omitempty"`
	Peer     *vpn.Peer   `json:"peer,omitempty"`
	Format   string      `json:"format,omitempty"`
	Password string      `json:"password,omitempty"`
	Ticket   string      `json:"ticket,omitempty"`
	Confirm  bool        `json:"confirm_secret,omitempty"`
}

func vpnHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
}
func (a *api) vpnPanel(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vpnHeaders(w)
		req := vpn.Request{Action: action}
		if action == "status" {
			if r.URL.RawQuery != "" || r.Header.Get("Origin") != "" && !sameOrigin(r) {
				vpnError(w, 403, "vpn_denied")
				return
			}
			if !a.authorizeAdministrator(w, r) {
				return
			}
		} else {
			if !a.authorizeNetworkMutation(w, r) {
				return
			}
			var body vpnForm
			if r.URL.RawQuery != "" || decodeJSON(w, r, &body) != nil {
				vpnError(w, 400, "vpn_invalid")
				return
			}
			req.Revision, req.Name, req.Peer, req.Server, req.Confirm = body.Revision, body.Name, body.Peer, body.Server, body.Confirm
			if action == "confirm" {
				if body.Format != "export" && body.Format != "qr" || body.Ticket != "" || len(body.Password) == 0 || len(body.Password) > 1024 {
					vpnError(w, 400, "vpn_invalid")
					return
				}
				req.Action = body.Format
			} else if body.Format != "" || body.Password != "" || body.Ticket != "" && action != "export" && action != "qr" {
				vpnError(w, 400, "vpn_invalid")
				return
			}
			if !vpn.ValidPanelRequest(req) {
				vpnError(w, 400, "vpn_invalid")
				return
			}
			if action == "confirm" || action == "export" || action == "qr" {
				if !req.Confirm {
					vpnError(w, 400, "vpn_invalid")
					return
				}
				cookie, e := r.Cookie(sessionCookieName)
				if e != nil {
					vpnError(w, 403, "vpn_denied")
					return
				}
				grant := vpnGrant{sha256.Sum256([]byte(cookie.Value)), req.Revision, req.Name, req.Action}
				if action == "confirm" {
					if !a.admitPasswordCheck(w, r, 1) {
						return
					}
					defer a.passwords.release()
					if _, err := admin.Verify(r.Context(), a.db, body.Password); err != nil {
						vpnError(w, 403, "vpn_denied")
						return
					}
					token := a.vpnGrants.issue(a.now(), grant)
					if token == "" {
						vpnError(w, 429, "vpn_busy")
						return
					}
					writeJSON(w, 200, map[string]string{"ticket": token})
					return
				}
				if !a.vpnGrants.consume(a.now(), body.Ticket, grant) {
					vpnError(w, 403, "vpn_denied")
					return
				}
			}
		}
		resp, e := privilegedagent.SendLAN(r.Context(), agentSocketPath(), privilegedagent.Request{Operation: "vpn-panel", VPN: &req})
		if e != nil || resp.Error != "" {
			switch resp.Error {
			case "vpn_invalid":
				vpnError(w, 400, resp.Error)
			case "vpn_restricted":
				vpnError(w, 403, resp.Error)
			case "vpn_changed":
				vpnError(w, 409, resp.Error)
			default:
				vpnError(w, 503, "vpn_unavailable")
			}
			return
		}
		if action == "export" || action == "qr" {
			if resp.VPNSecret == nil || len(*resp.VPNSecret) == 0 || resp.VPN != nil {
				vpnError(w, 503, "vpn_unavailable")
				return
			}
			defer clear(*resp.VPNSecret)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", "attachment; filename=wireguard.conf")
			if action == "qr" {
				w.Header().Set("Content-Type", "image/png")
				w.Header().Set("Content-Disposition", "inline")
			}
			w.Write(*resp.VPNSecret)
			return
		}
		if resp.VPN == nil {
			vpnError(w, 503, "vpn_unavailable")
			return
		}
		writeJSON(w, 200, resp.VPN)
	}
}

func vpnError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}
