package main

import (
	"log"
	"net/http"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) ddnsPanel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	req := privilegedagent.Request{Operation: "ddns-panel"}
	if r.Method == http.MethodPut {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		var input struct {
			Change   *ddns.Change `json:"change"`
			Password string       `json:"password"`
			Confirm  bool         `json:"confirm"`
		}

		if decodeLimitedJSON(w, r, &input, 8192) != nil || input.Change == nil || !input.Confirm || !input.Change.Valid() {
			log.Printf("optional_settings service=%s invalid", req.Operation)
			writeJSON(w, 400, map[string]string{"error": "invalid_settings"})
			return
		}
		if !a.admitPasswordCheck(w, r, 1) {
			return
		}
		defer a.passwords.release()
		if _, err := admin.Verify(r.Context(), a.db, input.Password); err != nil {
			log.Printf("optional_settings service=%s denied", req.Operation)
			writeJSON(w, 403, map[string]string{"error": "service_auth_failed"})
			return
		}
		req.DDNSChange = input.Change
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	res, err := privilegedagent.SendLAN(r.Context(), agentSocketPath(), req)
	if err == nil && res.DDNS != nil {
		writeJSON(w, 200, res.DDNS)
		return
	}
	status := 503
	switch res.Error {
	case "invalid_settings", "credentials_required", "duplicate_record", "profile_limit":
		status = 400
	case "manual_config", "settings_changed", "service_busy":
		status = 409
	case "service_protected":
		status = 403
	default:
		res.Error = "service_unavailable"
	}
	writeJSON(w, status, map[string]string{"error": res.Error})
}
