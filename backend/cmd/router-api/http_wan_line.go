package main

import (
	"context"
	"net/http"
	"time"

	networkinventory "github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) wanProfile(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	response, err := privilegedagent.SendWANProfile(ctx, agentSocketPath())
	if err != nil || response.Error != "" || response.WANProfile == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "wan_profile_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, response.WANProfile)
}

func (a *api) wanLineStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	response, err := privilegedagent.SendWANLine(ctx, agentSocketPath(), nil)
	if err != nil || response.Error != "" || response.WANLineStatus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "wan_line_status_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, response.WANLineStatus)
}

func (a *api) applyWANLineSettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var config networkinventory.WANLineConfig
	if decodeJSON(w, r, &config) != nil || config.Revision == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if err := networkinventory.ValidateWANLine(config); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	response, err := privilegedagent.SendWANLine(ctx, agentSocketPath(), &config)
	if err != nil || response.Error != "" {
		writePPPoEChangeError(w, response.Error, "wan_line_apply_failed")
		return
	}
	if tx := response.PPPoETransaction; tx != nil {
		writeJSON(w, http.StatusAccepted, struct {
			networkinventory.PPPoETransaction
			Kind string `json:"kind"`
		}{*tx, "pppoe"})
		return
	}
	if tx := response.StaticWANTransaction; tx != nil {
		writeJSON(w, http.StatusAccepted, struct {
			networkinventory.StaticWANTransaction
			Kind string `json:"kind"`
		}{*tx, "static-wan"})
		return
	}
	writePPPoEChangeError(w, "", "wan_line_apply_failed")
}
