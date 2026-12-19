package main

import (
	"context"
	"encoding/hex"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/resolver"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) readLANDNS(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "lan-dns-status"})
	if err != nil || response.DNSStatus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "lan_dns_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, response.DNSStatus)
}

func (a *api) changeLANDNS(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	request := privilegedagent.Request{Operation: "lan-dns-clear"}
	if r.Method == http.MethodPut {
		var config network.LANDNSConfig
		if decodeLimitedJSON(w, r, &config, network.DNSWireLimit-1024) != nil || network.ValidateLANDNS(config) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_lan_dns"})
			return
		}
		request.Operation = "lan-dns-save"
		request.DNSConfig = &config
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), request)
	if err == nil && response.Status == "saved" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	status := http.StatusServiceUnavailable
	switch response.Error {
	case "invalid_lan_dns":
		status = http.StatusBadRequest
	case "network_change_pending", "lan_dns_conflict":
		status = http.StatusConflict
	default:
		response.Error = "lan_dns_unavailable"
	}
	writeJSON(w, status, map[string]string{"error": response.Error})
}

func (a *api) probeLANDNS(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var input struct {
		Name     string `json:"name"`
		Revision string `json:"revision"`
	}
	if decodeJSON(w, r, &input) != nil || !resolver.ProbeName(input.Name) || len(input.Revision) != 64 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_lan_dns"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if _, err := hex.DecodeString(input.Revision); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_lan_dns"})
		return
	}
	status, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "lan-dns-status"})
	if err != nil || status.DNSStatus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "lan_dns_unavailable"})
		return
	}
	current := status.DNSStatus
	if !current.Managed || current.Revision != input.Revision || current.Config.Resolver == nil || !current.Config.Resolver.DNSSEC {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "lan_dns_conflict"})
		return
	}
	result := "unknown"
	local := false
	for _, record := range current.Config.Records {
		if input.Name == record.Name || strings.HasSuffix(input.Name, "."+record.Name) {
			local = true
		}
	}
	lan, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "lan-status"})
	if err == nil && lan.LANStatus != nil && lan.LANStatus.Managed && !local {
		if prefix, err := netip.ParsePrefix(lan.LANStatus.Config.Address); err == nil {
			result = resolver.Probe(ctx, prefix.Addr().String(), input.Name)
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"validation": result})
}
