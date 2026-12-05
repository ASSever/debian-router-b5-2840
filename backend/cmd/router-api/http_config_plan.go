package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/configplan"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
)

func (a *api) previewConfigPlan(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var request struct {
		Revision *int64 `json:"revision"`
		PlanID   string `json:"plan_id,omitempty"`
		configplan.Options
	}
	if err := decodeLimitedJSON(w, r, &request, 16<<10); err != nil || request.Revision == nil ||
		*request.Revision < 0 || len(request.PlanID) > 85 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_plan_request"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	saved, err := desiredstate.Read(ctx, a.db)
	if err != nil {
		desiredError(w, err)
		return
	}
	if saved.Revision != *request.Revision {
		writePlanError(w, configplan.ErrStale)
		return
	}
	plan, err := a.plans.Preview(ctx, saved, request.Options, request.PlanID, a.now())
	if err != nil {
		writePlanError(w, err)
		return
	}
	latest, err := desiredstate.Read(ctx, a.db)
	if err != nil {
		desiredError(w, err)
		return
	}
	if latest.Revision != plan.Revision || !a.now().Before(plan.ExpiresAt) {
		writePlanError(w, configplan.ErrStale)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func writePlanError(w http.ResponseWriter, err error) {
	status := http.StatusUnprocessableEntity
	switch {
	case errors.Is(err, configplan.ErrStale):
		status = http.StatusConflict
	case errors.Is(err, configplan.ErrUnavailable):
		status = http.StatusServiceUnavailable
	case errors.Is(err, configplan.ErrBusy):
		status = http.StatusTooManyRequests
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
