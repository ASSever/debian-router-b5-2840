package main

import (
	"context"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) readLANDHCPLeases(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "lan-dhcp-leases"})
	if err != nil || response.DHCPLeases == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": network.ErrLANDHCPLeasesUnavailable.Error()})
		return
	}
	writeJSON(w, http.StatusOK, response.DHCPLeases)
}
