package main

import (
	"context"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/sqm"
)

func (a *api) sqm(w http.ResponseWriter, r *http.Request) {
	req := privilegedagent.Request{Operation: "sqm-status"}
	if r.Method == http.MethodPut {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		if !a.confirmDeviceOrigin(w, r) {
			return
		}
		var change sqm.Change
		if decodeJSON(w, r, &change) != nil || !change.Valid() {
			writeJSON(w, 400, map[string]string{"error": "invalid_sqm"})
			return
		}
		req.Operation = "sqm-change"
		req.SQM = &change
	}
	ctx, cancel := context.WithTimeout(r.Context(), 16*time.Second)
	defer cancel()
	resp, err := privilegedagent.SendLAN(ctx, agentSocketPath(), req)
	if resp.Error == "sqm_conflict" {
		writeJSON(w, 409, map[string]string{"error": "sqm_conflict"})
		return
	}
	if err != nil || resp.SQM == nil {
		writeJSON(w, 503, map[string]string{"error": "sqm_unavailable"})
		return
	}
	writeJSON(w, 200, resp.SQM)
}
