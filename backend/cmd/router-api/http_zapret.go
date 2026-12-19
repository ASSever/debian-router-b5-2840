package main

import (
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"net/http"
)

func (a *api) zapret(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req := privilegedagent.Request{Operation: "zapret-" + action}
		if action == "status" {
			if !a.authorizeAdministrator(w, r) {
				return
			}
		} else {
			if !a.authorizeNetworkMutation(w, r) {
				return
			}
			var change privilegedagent.ZapretChange
			if decodeJSON(w, r, &change) != nil || !privilegedagent.ValidZapret(req.Operation, &change) {
				proxyImportError(w, 400, "zapret_invalid")
				return
			}
			req.Zapret = &change
		}
		resp, err := privilegedagent.SendLAN(r.Context(), agentSocketPath(), req)
		if err != nil || resp.ZapretStatus == nil || resp.Error != "" {
			switch resp.Error {
			case "zapret_invalid":
				proxyImportError(w, 400, resp.Error)
			case "zapret_changed", "zapret_incompatible", "zapret_busy":
				proxyImportError(w, 409, resp.Error)
			case "zapret_rolled_back", "zapret_rollback_failed":
				proxyImportError(w, 503, resp.Error)
			default:
				proxyImportError(w, 503, "zapret_unavailable")
			}
			return
		}
		writeJSON(w, 200, resp.ZapretStatus)
	}
}
