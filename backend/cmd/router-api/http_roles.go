package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) networkRoleStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	reply, err := privilegedagent.RoleRequest(ctx, agentSocketPath(), privilegedagent.Request{Operation: "roles-status"})
	if err != nil || reply.Error != "" || reply.RoleState == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_role_status_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, reply.RoleState)
}

func roleManagementIngress(r *http.Request) bool {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}
	addr, err := netip.ParseAddrPort(local.String())
	return err == nil && addr.Addr().IsLoopback() && addr.Port() == 8081
}

func (a *api) networkRoleChange(operation string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		if !roleManagementIngress(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "role_management_required"})
			return
		}
		request := privilegedagent.Request{Operation: "roles-" + operation}
		if operation == "preview" || operation == "apply" {
			var body privilegedagent.RoleChangeRequest
			if err := decodeJSON(w, r, &body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
				return
			}
			request.RoleChange = &body
		} else if operation != "resume" {
			var body struct {
				TransactionID string `json:"transaction_id"`
			}
			if err := decodeJSON(w, r, &body); err != nil || !validStaticWANTransactionID(body.TransactionID) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
				return
			}
			request.TransactionID = body.TransactionID
		}
		ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
		defer cancel()
		reply, err := privilegedagent.RoleRequest(ctx, agentSocketPath(), request)
		if err != nil {
			reply.Error = "network_role_change_failed"
		}
		if reply.Error != "" {
			status := http.StatusConflict
			switch reply.Error {
			case network.ErrRoleSelection.Error(), "invalid_request":
				status = http.StatusBadRequest
			case "network_role_change_failed":
				status = http.StatusServiceUnavailable
			}
			writeJSON(w, status, map[string]string{"error": reply.Error})
			return
		}
		switch operation {
		case "preview":
			writeJSON(w, http.StatusOK, reply.RolePlan)
		case "apply":
			writeJSON(w, http.StatusAccepted, reply.StaticWANTransaction)
		default:
			writeJSON(w, http.StatusOK, map[string]string{"status": reply.Status})
		}
	}
}
