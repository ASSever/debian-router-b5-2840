package main

import (
	"net/http"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func (a *api) reservePanel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		r.Header.Set("X-Router-Passive", "1")
	}
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	q, ok := network.DecodeReserveRequest(r.Body, r.Method == http.MethodPut)
	if !ok || r.URL.RawQuery != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reserve_invalid"})
		return
	}
	result := network.SendReserve(r.Context(), q)
	if result.State != nil && result.Error == "" {
		writeJSON(w, http.StatusOK, result.State)
		return
	}
	switch result.Error {
	case "reserve_conflict":
		writeJSON(w, http.StatusConflict, result)
	case "reserve_invalid":
		writeJSON(w, http.StatusBadRequest, result)
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "reserve_offline"})
	}
}
