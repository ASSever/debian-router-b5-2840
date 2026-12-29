package main

import (
	"net/http"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

func (a *api) simulatePath(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	d, err := pathpolicy.Simulate(r.Body)
	if err != nil || r.URL.RawQuery != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_snapshot"})
		return
	}
	writeJSON(w, http.StatusOK, d)
}
