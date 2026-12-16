package main

import (
	"context"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) readLANNeighbors(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "lan-neighbors"})
	if err != nil || response.LANNeighbors == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": network.ErrLANNeighborsUnavailable.Error()})
		return
	}
	writeJSON(w, http.StatusOK, response.LANNeighbors)
}
