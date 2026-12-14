package main

import (
	"context"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) applyWANProvider(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	if !roleManagementIngress(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": network.ErrDHCPWANControl.Error()})
		return
	}
	var request network.WANProviderRequest
	if decodeJSON(w, r, &request) != nil || request.Revision == nil ||
		network.ValidateWANProvider(request.WANProviderConfig) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_wan_dhcp_provider"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	reply, err := privilegedagent.SendWANProvider(ctx, agentSocketPath(), request)
	if err != nil || reply.Error != "" || reply.StaticWANTransaction == nil {
		writePPPoEChangeError(w, reply.Error, "wan_provider_apply_failed")
		return
	}
	writeJSON(w, http.StatusAccepted, reply.StaticWANTransaction)
}

func (a *api) wanDHCP(operation string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		if !roleManagementIngress(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": network.ErrDHCPWANControl.Error()})
			return
		}
		var action network.WANDHCPAction
		if decodeJSON(w, r, &action) != nil || network.ValidateWANDHCPAction(operation, action) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 17*time.Second)
		defer cancel()
		reply, err := privilegedagent.SendWANDHCP(ctx, agentSocketPath(), operation, action)
		status := http.StatusOK
		if err != nil || (reply.Error == "" && reply.WANDHCPResult == nil) {
			reply.Error = "dhcp_wan_action_failed"
		}
		if reply.Error != "" {
			switch reply.Error {
			case "invalid_request":
				status = http.StatusBadRequest
			case network.ErrDHCPWANRevision.Error(), network.ErrDHCPWANMode.Error(), network.ErrWANMode.Error(), "link_down", "network_change_conflict":
				status = http.StatusConflict
			case network.ErrDHCPWANControl.Error():
				status = http.StatusForbidden
			default:
				status = http.StatusServiceUnavailable
			}
			writeJSON(w, status, map[string]string{"error": reply.Error})
			return
		}
		if reply.WANDHCPResult.Transaction != nil {
			status = http.StatusAccepted
		}
		writeJSON(w, status, reply.WANDHCPResult)
	}
}
