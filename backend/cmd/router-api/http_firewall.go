package main

import (
	"context"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) firewallSettings(w http.ResponseWriter, r *http.Request) {
	operation := "firewall-status"
	var zoneRevision *int
	if r.Method == http.MethodPost {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		operation = "firewall-apply"
		if r.URL.Path == "/api/network/firewall/zones" {
			var body struct {
				ZoneRevision *int `json:"zone_revision"`
			}
			if err := decodeJSON(w, r, &body); err != nil || body.ZoneRevision == nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
				return
			}
			zoneRevision = body.ZoneRevision
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: operation, FirewallZoneRevision: zoneRevision})
	switch {
	case err == nil && response.Firewall != nil:
		writeJSON(w, http.StatusOK, response.Firewall)
	case err == nil && response.StaticWANTransaction != nil:
		writeJSON(w, http.StatusAccepted, response.StaticWANTransaction)
	case response.Error == "network_change_pending", response.Error == network.ErrFirewallZoneRevision.Error():
		writeJSON(w, http.StatusConflict, map[string]string{"error": response.Error})
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "firewall_unavailable"})
	}
}

func (a *api) firewallRuleSettings(w http.ResponseWriter, r *http.Request) {
	request := privilegedagent.Request{Operation: "firewall-rules-status"}
	if r.Method == http.MethodPut {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		if !a.confirmDeviceOrigin(w, r) {
			return
		}
		var rules network.FirewallRules
		if decodeLimitedJSON(w, r, &rules, network.FirewallRulesWireLimit) != nil || network.ValidateFirewallPolicyRequest(rules) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_firewall_rules"})
			return
		}
		request.Operation = "firewall-rules-apply"
		request.FirewallRules = &rules
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), request)
	switch {
	case err == nil && response.RuleSettings != nil:
		writeJSON(w, http.StatusOK, response.RuleSettings)
	case err == nil && response.StaticWANTransaction != nil:
		writeJSON(w, http.StatusAccepted, response.StaticWANTransaction)
	case err == nil && response.Error == "invalid_firewall_rules":
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": response.Error})
	case err == nil && (response.Error == "network_change_pending" || response.Error == network.ErrFirewallRulesRevision.Error()):
		writeJSON(w, http.StatusConflict, map[string]string{"error": response.Error})
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "firewall_unavailable"})
	}
}
