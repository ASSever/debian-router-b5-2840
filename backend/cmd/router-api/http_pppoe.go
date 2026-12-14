package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	networkinventory "github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func applyPPPoEToAgent(ctx context.Context, config networkinventory.PPPoEConfig) (networkinventory.PPPoETransaction, error) {
	response, err := privilegedagent.SendApplyPPPoE(ctx, agentSocketPath(), config)
	if err == nil && response.Error != "" {
		return networkinventory.PPPoETransaction{}, errors.New(response.Error)
	}
	if err != nil || response.Error != "" || response.PPPoETransaction == nil {
		return networkinventory.PPPoETransaction{}, errors.New("apply PPPoE configuration")
	}
	return *response.PPPoETransaction, nil
}

func readPPPoEStatusFromAgent(ctx context.Context) (networkinventory.PPPoEStatus, error) {
	response, err := privilegedagent.SendPPPoEStatus(ctx, agentSocketPath())
	if err != nil || response.Error != "" || response.PPPoEStatus == nil {
		return networkinventory.PPPoEStatus{}, errors.New("read PPPoE status")
	}
	return *response.PPPoEStatus, nil
}

func confirmPPPoEAtAgent(ctx context.Context, id string) error {
	response, err := privilegedagent.SendConfirmPPPoE(ctx, agentSocketPath(), id)
	if err != nil || response.Error != "" || response.Status != "confirmed" {
		return errors.New("confirm PPPoE configuration")
	}
	return nil
}

func rollbackPPPoEAtAgent(ctx context.Context, id string) error {
	response, err := privilegedagent.SendRollbackPPPoE(ctx, agentSocketPath(), id)
	if err != nil || response.Error != "" || response.Status != "rolled_back" {
		return errors.New("roll back PPPoE configuration")
	}
	return nil
}

func reconnectPPPoEAtAgent(ctx context.Context, revision *uint64) error {
	response, err := privilegedagent.SendReconnectPPPoE(ctx, agentSocketPath(), revision)
	if err == nil && response.Error != "" {
		return errors.New(response.Error)
	}
	if err != nil || response.Error != "" || response.Status != "reconnecting" {
		return errors.New("reconnect PPPoE")
	}
	return nil
}

func (a *api) pppoeStatus(w http.ResponseWriter, r *http.Request) {
	if a.readPPPoEStatus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "pppoe_unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	status, err := a.readPPPoEStatus(ctx)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "pppoe_status_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (a *api) applyPPPoESettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var config networkinventory.PPPoEConfig
	if decodeJSON(w, r, &config) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if err := networkinventory.ValidatePPPoEConfig(config); err != nil {
		code := "invalid_pppoe_config"
		if errors.Is(err, networkinventory.ErrPPPoEUsername) {
			code = "invalid_pppoe_username"
		} else if errors.Is(err, networkinventory.ErrPPPoEPassword) {
			code = "invalid_pppoe_password"
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": code})
		return
	}
	if a.applyPPPoE == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "pppoe_unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	transaction, err := a.applyPPPoE(ctx, config)
	if err != nil {
		writePPPoEChangeError(w, err.Error(), "pppoe_apply_failed")
		return
	}
	writeJSON(w, http.StatusAccepted, transaction)
}

func (a *api) confirmPPPoESettings(w http.ResponseWriter, r *http.Request) {
	a.finishPPPoESettings(w, r, true)
}

func (a *api) rollbackPPPoESettings(w http.ResponseWriter, r *http.Request) {
	a.finishPPPoESettings(w, r, false)
}

func (a *api) finishPPPoESettings(w http.ResponseWriter, r *http.Request, confirm bool) {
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
	operation := a.rollbackPPPoE
	result := "rolled_back"
	if confirm {
		operation = a.confirmPPPoE
		result = "confirmed"
	}
	if operation == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "pppoe_unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	if operation(ctx, request.TransactionID) != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "pppoe_transaction_failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": result})
}

func (a *api) reconnectPPPoESettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	if a.reconnectPPPoE == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "pppoe_unavailable"})
		return
	}
	var request struct {
		Revision *uint64 `json:"revision,omitempty"`
	}
	if r.Body != http.NoBody && decodeJSON(w, r, &request) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	if err := a.reconnectPPPoE(ctx, request.Revision); err != nil {
		writePPPoEChangeError(w, err.Error(), "pppoe_reconnect_failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reconnecting"})
}

func (a *api) disconnectPPPoE(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	if !roleManagementIngress(r) {
		writePPPoEChangeError(w, networkinventory.ErrDHCPWANControl.Error(), "pppoe_leave_failed")
		return
	}
	var request struct {
		networkinventory.PPPoELeave
		Mask string `json:"mask,omitempty"`
	}
	if decodeJSON(w, r, &request) != nil || (request.Mask != "" && request.Static == nil) {
		writePPPoEChangeError(w, "invalid_request", "pppoe_leave_failed")
		return
	}
	if request.Static != nil {
		config, err := networkinventory.NormalizeStaticWAN(*request.Static, request.Mask)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": staticWANInputCode(err)})
			return
		}
		request.Static = &config
	}
	if networkinventory.ValidatePPPoELeave(request.PPPoELeave) != nil {
		writePPPoEChangeError(w, "invalid_request", "pppoe_leave_failed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	reply, err := privilegedagent.SendLeavePPPoE(ctx, agentSocketPath(), request.PPPoELeave)
	if err != nil || reply.Error != "" || reply.PPPoETransaction == nil {
		writePPPoEChangeError(w, reply.Error, "pppoe_leave_failed")
		return
	}
	writeJSON(w, http.StatusAccepted, reply.PPPoETransaction)
}

func writePPPoEChangeError(w http.ResponseWriter, code, fallback string) {
	status := http.StatusConflict
	switch code {
	case networkinventory.ErrDHCPWANControl.Error():
		status = http.StatusForbidden
	case "invalid_request", networkinventory.ErrPPPoELineSize.Error(), networkinventory.ErrWANProvider.Error():
		status = http.StatusBadRequest
	case "network_change_conflict", "link_down", "pppoe_not_configured",
		networkinventory.ErrDHCPWANRevision.Error(), networkinventory.ErrWANMode.Error(),
		networkinventory.ErrDHCPWANMode.Error(), networkinventory.ErrWANProviderMetric.Error(),
		networkinventory.ErrPPPoENoSavedPassword.Error(), networkinventory.ErrPPPoERoutedIPv6.Error(),
		networkinventory.ErrStaticWANOverlap.Error():
	default:
		status, code = http.StatusServiceUnavailable, fallback
	}
	writeJSON(w, status, map[string]string{"error": code})
}
