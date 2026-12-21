package main

import (
	"log"
	"net/http"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) containers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	response, err := privilegedagent.SendRequest(r.Context(), agentSocketPath(), "container-status")
	if err != nil || response.Containers == nil {
		writeJSON(w, 503, map[string]string{"error": "service_unavailable"})
		return
	}
	writeJSON(w, 200, response.Containers)
}

func (a *api) serviceRegistry(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeAdministrator(w, r) {
		return
	}
	response, err := privilegedagent.SendRequest(r.Context(), agentSocketPath(), "service-registry")
	if err != nil || response.Registry == nil {
		writeJSON(w, 503, map[string]string{"error": "service_unavailable"})
		return
	}
	writeJSON(w, 200, response.Registry)
}

func (a *api) changeService(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	invalid := func(code string, status int) {
		log.Printf("service_operation denied=%s", code)
		writeJSON(w, status, map[string]string{"error": code})
	}
	var body struct {
		privilegedagent.ServiceChange
		Password string `json:"password"`
		Confirm  bool   `json:"confirm"`
	}
	if decodeLimitedJSON(w, r, &body, 4096) != nil || !body.Confirm {
		invalid("invalid_service_request", 400)
		return
	}
	if code := body.ServiceChange.Validate(); code != "" {
		status := 400
		if code == "service_protected" {
			status = 403
		}
		invalid(code, status)
		return
	}
	if !a.admitPasswordCheck(w, r, 1) {
		return
	}
	defer a.passwords.release()
	if _, err := admin.Verify(r.Context(), a.db, body.Password); err != nil {
		invalid("service_auth_failed", 403)
		return
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	response, err := privilegedagent.SendLAN(r.Context(), agentSocketPath(), privilegedagent.Request{Operation: "service-change", ServiceChange: &body.ServiceChange})
	if err == nil && response.ServiceResult != nil {
		writeJSON(w, 200, response.ServiceResult)
		return
	}
	switch response.Error {
	case "service_busy", "service_changed":
		writeJSON(w, 409, map[string]string{"error": response.Error})
	case "service_protected":
		invalid("service_protected", 403)
	case "service_rolled_back", "service_restore_failed":
		writeJSON(w, 503, map[string]string{"error": response.Error})
	default:
		writeJSON(w, 503, map[string]string{"error": "service_unavailable"})
	}
}
