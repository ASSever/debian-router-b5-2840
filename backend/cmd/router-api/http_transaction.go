package main

import (
	"context"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func networkTransactionStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	response, err := privilegedagent.SendRequest(ctx, agentSocketPath(), "network-transaction-status")
	if err != nil || response.Error != "" || response.TransactionStatus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_transaction_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, response.TransactionStatus)
}
