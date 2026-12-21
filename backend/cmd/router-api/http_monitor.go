package main

import (
	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"net/http"
)

func (a *api) changeMonitor(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var change monitor.Change
	if decodeLimitedJSON(w, r, &change, 12000) != nil || change.Validate() != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid_monitor"})
		return
	}
	response, err := privilegedagent.SendMonitor(r.Context(), agentSocketPath(), &change)
	if err == nil && response.MonitorConfig != nil {
		writeJSON(w, 200, response.MonitorConfig)
		return
	}
	switch response.Error {
	case "revision_conflict", "external_config":
		writeJSON(w, 409, map[string]string{"error": response.Error})
	case "invalid_monitor":
		writeJSON(w, 400, map[string]string{"error": response.Error})
	default:
		writeJSON(w, 503, map[string]string{"error": "monitor_unavailable"})
	}
}
