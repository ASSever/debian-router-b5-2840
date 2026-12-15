package main

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

var wanDiagnosticLock sync.Mutex

func wanStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	state, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "wan-status"})
	if err != nil || state.WANStatus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "wan_status_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, state.WANStatus)
}

func (a *api) wanDiagnostic(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	query := r.URL.RawQuery
	if query != "" && query != "public_ipv4=1" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if !wanDiagnosticLock.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "diagnostic_in_progress"})
		return
	}
	defer wanDiagnosticLock.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	stateCtx, stopState := context.WithTimeout(ctx, 4*time.Second)
	state, err := privilegedagent.SendLAN(stateCtx, agentSocketPath(), privilegedagent.Request{Operation: "wan-status"})
	stopState()
	if err != nil || state.WANStatus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "diagnostic_unavailable"})
		return
	}
	report, err := network.RunWANDiagnostic(ctx, *state.WANStatus, query == "public_ipv4=1")
	if err != nil || ctx.Err() != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "diagnostic_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, report)
}
