package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) lanSegments(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	request := privilegedagent.Request{Operation: "lan-segments"}
	if r.Method == http.MethodPost {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		var plan network.LANSegmentPlan
		if decodeJSON(w, r, &plan) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": network.ErrLANSegmentInvalid.Error()})
			return
		}
		if err := network.ValidateLANSegmentDraft(plan); err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, network.ErrLANSegmentOverlap) {
				status = http.StatusConflict
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		request.Operation, request.LANSegmentPlan = "lan-segment-plan", &plan
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), request)
	if err == nil && response.LANSegments != nil {
		writeJSON(w, http.StatusOK, response.LANSegments)
		return
	}
	status := http.StatusServiceUnavailable
	switch response.Error {
	case "invalid_lan_segment":
		status = http.StatusBadRequest
	case "lan_segment_reference", "lan_segment_overlap", "lan_segment_active_limit", "lan_segment_delete_blocked":
		status = http.StatusConflict
	default:
		response.Error = "lan_segments_unavailable"
	}
	writeJSON(w, status, map[string]string{"error": response.Error})
}
