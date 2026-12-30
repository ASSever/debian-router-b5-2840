package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"net/http"
	"net/netip"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

type vpnReceipt struct {
	Ticket        string `json:"ticket"`
	Action        string `json:"action,omitempty"`
	Revision      string `json:"revision,omitempty"`
	Password      string `json:"password,omitempty"`
	Confirm       bool   `json:"confirm,omitempty"`
	ConfirmDirect bool   `json:"confirm_direct,omitempty"`
}

// Reject unknown, duplicate, differently cased and null fields, including
// fields nested in the selected device. Limit the wire size before parsing.
func readVPNForm(body io.Reader, dst any) bool {
	raw, e := io.ReadAll(io.LimitReader(body, 12289))
	defer clear(raw)
	if e != nil || len(raw) > 12288 || json.Unmarshal(raw, dst) != nil {
		return false
	}
	canonical, e := json.Marshal(dst)
	defer clear(canonical)
	a, b := jsontext.Value(raw), jsontext.Value(canonical)
	return e == nil && a.Canonicalize() == nil && b.Canonicalize() == nil && bytes.Equal(a, b)
}

func vpnControlRequest(w http.ResponseWriter, r *http.Request, op string, change vpn.Request) *vpn.Panel {
	resp, e := privilegedagent.SendLAN(r.Context(), agentSocketPath(), privilegedagent.Request{Operation: op, VPN: &change})
	if e == nil && resp.Error == "" && resp.VPN != nil && resp.VPN.Revision != "" && resp.VPNSecret == nil {
		return resp.VPN
	}
	switch resp.Error {
	case "vpn_invalid":
		vpnError(w, 400, resp.Error)
	case "vpn_changed":
		vpnError(w, 409, resp.Error)
	case "vpn_restricted":
		vpnError(w, 403, resp.Error)
	default:
		vpnError(w, 503, "vpn_unavailable")
	}
	return nil
}

func (a *api) vpnControl(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vpnHeaders(w)
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		if (action == "prepare" || action == "apply") && !a.confirmDeviceOrigin(w, r) {
			return
		}
		cookie, e := r.Cookie(sessionCookieName)
		if e != nil || r.URL.RawQuery != "" {
			vpnError(w, 400, "vpn_invalid")
			return
		}
		session := sha256.Sum256([]byte(cookie.Value))
		switch action {
		case "cancel", "apply":
			a.finishVPN(w, r, action, session)
		case "check", "prepare", "probe":
			var change vpn.Request
			if !readVPNForm(r.Body, &change) {
				vpnError(w, 400, "vpn_invalid")
				return
			}
			if action == "check" {
				preview, e := vpn.CheckProfile(change)
				if e != nil {
					vpnError(w, 400, "vpn_invalid")
					return
				}
				writeJSON(w, 200, json.RawMessage(preview))
				return
			}
			if !vpn.ValidControl(change) || (action == "probe") != (change.Action == "client-probe") {
				vpnError(w, 400, "vpn_invalid")
				return
			}
			if action == "probe" {
				if p := vpnControlRequest(w, r, "vpn-control", change); p != nil {
					writeJSON(w, 200, p)
				}
				return
			}
			a.prepareVPN(w, r, session, change)
		default:
			vpnError(w, 400, "vpn_invalid")
		}
	}
}

func (a *api) prepareVPN(w http.ResponseWriter, r *http.Request, session [32]byte, change vpn.Request) {
	p := vpnControlRequest(w, r, "vpn-panel", vpn.Request{Action: "status"})
	if p == nil {
		return
	}
	if p.Revision != change.Revision {
		vpnError(w, 409, "vpn_changed")
		return
	}
	if p.Restricted && !change.Stops() {
		a.vpnDrafts.forget(session)
		vpnError(w, 403, "vpn_restricted")
		return
	}
	if vpnSelfBlock(change, p, r.RemoteAddr) {
		vpnError(w, 409, "vpn_management_client")
		return
	}
	var preview json.RawMessage
	if change.Action == "client-import" {
		data, e := vpn.CheckProfile(vpn.Request{Action: "client-check", Config: change.Config, Selection: change.Selection})
		if e != nil {
			vpnError(w, 400, "vpn_invalid")
			return
		}
		preview = data
	}
	ticket := a.vpnDrafts.prepare(session, a.now(), change)
	if ticket == "" {
		vpnError(w, 429, "vpn_busy")
		return
	}
	writeJSON(w, 200, struct {
		Ticket   string          `json:"ticket"`
		Action   string          `json:"action"`
		Revision string          `json:"revision"`
		Expires  int             `json:"expires_seconds"`
		Preview  json.RawMessage `json:"preview,omitempty"`
	}{ticket, change.Action, change.Revision, int(vpnPreviewTTL.Seconds()), preview})
}

func vpnSelfBlock(change vpn.Request, p *vpn.Panel, remote string) bool {
	if change.Action != "client-protect" && change.Action != "client-enable" && change.Action != "client-auto" {
		return false
	}
	if p.Client.Profile == nil {
		return true
	}
	selected := p.Client.Profile.Selected
	addr, e := netip.ParseAddrPort(remote)
	return e != nil || addr.Addr().Unmap() == selected.IPv4 || addr.Addr() == selected.IPv6
}

func (a *api) finishVPN(w http.ResponseWriter, r *http.Request, action string, session [32]byte) {
	var form vpnReceipt
	if !readVPNForm(r.Body, &form) || form.Ticket == "" || len(form.Ticket) > 64 {
		vpnError(w, 400, "vpn_invalid")
		return
	}
	if action == "cancel" {
		if form != (vpnReceipt{Ticket: form.Ticket}) {
			vpnError(w, 400, "vpn_invalid")
			return
		}
		if _, ok := a.vpnDrafts.take(session, a.now(), form.Ticket); !ok {
			vpnError(w, 403, "vpn_denied")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !form.Confirm || len(form.Password) == 0 || len(form.Password) > 1024 || form.Action == "" || len(form.Revision) != 64 {
		vpnError(w, 400, "vpn_invalid")
		return
	}
	if !a.admitPasswordCheck(w, r, 1) {
		return
	}
	verified := func() bool {
		defer a.passwords.release()
		_, e := admin.Verify(r.Context(), a.db, form.Password)
		return e == nil
	}()
	change, ok := a.vpnDrafts.take(session, a.now(), form.Ticket)
	if !ok || !verified || change.Revision != form.Revision || change.Action != form.Action || change.ConfirmDirect != form.ConfirmDirect {
		vpnError(w, 403, "vpn_denied")
		return
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if change.Action == "client-protect" || change.Action == "client-enable" || change.Action == "client-auto" {
		p := vpnControlRequest(w, r, "vpn-panel", vpn.Request{Action: "status"})
		if p == nil {
			return
		}
		if p.Revision != change.Revision || vpnSelfBlock(change, p, r.RemoteAddr) {
			vpnError(w, 409, "vpn_changed")
			return
		}
	}
	if audit, ok := r.Context().Value(configAuditKey{}).(*auditedResponse); ok {
		audit.vpnAction = change.Action
	}
	if p := vpnControlRequest(w, r, "vpn-control", change); p != nil {
		writeJSON(w, 200, p)
	}
}
