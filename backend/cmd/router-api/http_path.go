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

func (a *api) editPath(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	cmd, err := pathpolicy.DecodeEdit(r.Body, r.Method == http.MethodPut)
	if err != nil || r.URL.RawQuery != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "editor_invalid"})
		return
	}
	st, err := pathpolicy.SendEdit(r.Context(), cmd)
	if err == nil {
		writeJSON(w, http.StatusOK, st)
		return
	}
	status := http.StatusServiceUnavailable
	switch err {
	case pathpolicy.ErrEditInvalid:
		status = http.StatusBadRequest
	case pathpolicy.ErrEditConflict, pathpolicy.ErrEditExpired:
		status = http.StatusConflict
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
