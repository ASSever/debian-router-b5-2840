package main

import (
	"context"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) igdPanel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	req := privilegedagent.Request{Operation: "igd-status"}
	if r.Method == http.MethodPost {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		var change network.IGDChange
		if decodeLimitedJSON(w, r, &change, 512) != nil || !change.Valid() {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_igd_change"})
			return
		}
		req.Operation = "igd-change"
		req.IGD = &change
	}
	if r.URL.RawQuery != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	res, err := privilegedagent.SendLAN(ctx, agentSocketPath(), req)
	switch {
	case err != nil || res.IGD == nil:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "igd_unavailable"})
	case res.IGD.State == "conflict":
		writeJSON(w, http.StatusConflict, map[string]string{"error": "igd_conflict"})
	default:
		writeJSON(w, http.StatusOK, res.IGD)
	}
}
