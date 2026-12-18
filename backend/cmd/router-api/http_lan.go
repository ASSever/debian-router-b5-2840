package main

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) readLANSettings(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "lan-status"})
	if err != nil || response.LANStatus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "lan_status_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, response.LANStatus)
}

func (a *api) applyLANSettings(w http.ResponseWriter, r *http.Request) {
	a.changeLANSettings(w, r, false)
}

func (a *api) previewLANSettings(w http.ResponseWriter, r *http.Request) {
	a.changeLANSettings(w, r, true)
}

func (a *api) changeLANSettings(w http.ResponseWriter, r *http.Request, preview bool) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var request struct {
		network.LANConfig
		Revision            *string `json:"revision,omitempty"`
		ConfirmDHCPDisabled bool    `json:"confirm_dhcp_disabled,omitempty"`
	}
	if decodeJSON(w, r, &request) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	config, err := network.NormalizeLAN(request.LANConfig)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if preview && request.Revision != nil || !preview && (request.Revision == nil || !network.ValidLANRevision(*request.Revision)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "lan_preview_required"})
		return
	}
	if preview && request.ConfirmDHCPDisabled || !preview && config.DHCPDisabled() && !request.ConfirmDHCPDisabled {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": network.ErrLANDHCPDisableConfirmation.Error()})
		return
	}
	operation := "lan-apply"
	if preview {
		operation = "lan-preview"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{
		Operation: operation, LANConfig: &config, LANRevision: request.Revision,
		LANConfirmDHCPDisabled: request.ConfirmDHCPDisabled,
	})
	switch {
	case response.LANConflict != nil:
		writeJSON(w, http.StatusConflict, struct {
			Error string `json:"error"`
			*network.LANConflict
		}{"lan_overlap", response.LANConflict})
	case response.Error == "network_change_pending", response.Error == "lan_reservation_conflict",
		response.Error == "lan_dns_address_conflict", response.Error == "lan_firewall_target_conflict",
		response.Error == "lan_routing_conflict", response.Error == "lan_preview_conflict",
		response.Error == "lan_bridge_conflict", response.Error == "lan_vlan_conflict", response.Error == "lan_segment_overlap":
		writeJSON(w, http.StatusConflict, map[string]string{"error": response.Error})
	case response.Error == network.ErrLANDHCPDisableConfirmation.Error():
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": response.Error})
	case err != nil:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "lan_apply_failed"})
	case preview && response.LANPreview != nil:
		writeJSON(w, http.StatusOK, response.LANPreview)
	case !preview && response.StaticWANTransaction != nil:
		writeJSON(w, http.StatusAccepted, response.StaticWANTransaction)
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "lan_apply_failed"})
	}
}

func (a *api) confirmLANSettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var request struct {
		TransactionID string `json:"transaction_id"`
	}
	if decodeJSON(w, r, &request) != nil || !validStaticWANTransactionID(request.TransactionID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	destination := lanRequestAddress(r)
	if destination == "" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "lan_confirmation_requires_new_address"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{
		Operation: "lan-confirm", TransactionID: request.TransactionID, LANDestination: destination,
	})
	if err != nil || response.Status != "confirmed" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "lan_confirmation_failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "confirmed"})
}

func lanRequestAddress(r *http.Request) string {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return ""
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil || port != network.LANPort {
		return ""
	}
	return host
}
