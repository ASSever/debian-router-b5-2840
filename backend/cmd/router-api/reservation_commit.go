package main

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) commitReservations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fail := func(status int, code string) { writeJSON(w, status, map[string]string{"error": code}) }
	if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		fail(403, "origin_rejected")
		return
	}
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(400, "invalid_reservation_batch")
		return
	}
	if fileFormat(r) != "json" {
		fail(415, "unsupported_format")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, reservationBatchLimit+1))
	if err != nil {
		fail(400, "invalid_reservation_batch")
		return
	}
	if len(raw) > reservationBatchLimit {
		fail(413, "reservation_batch_too_large")
		return
	}
	c, err := portable.DecodeReservationCommit(raw)
	if err != nil {
		fail(400, "invalid_reservation_batch")
		return
	}
	a.batchResponse(w, r, privilegedagent.Request{Operation: "reservation-commit", ReservationCommit: &c})
}

func (a *api) reservationResult(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.URL.Query().Get("id")
	if !network.ValidReservationID(id) || r.URL.RawQuery != "id="+id {
		writeJSON(w, 400, map[string]string{"error": "invalid_reservation_id"})
		return
	}
	a.batchResponse(w, r, privilegedagent.Request{Operation: "reservation-result", ReservationID: id})
}

func (a *api) batchResponse(w http.ResponseWriter, r *http.Request, req privilegedagent.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), req)
	if response.Error == "reservation_changed" {
		writeJSON(w, 409, map[string]string{"error": response.Error})
		return
	}
	if response.Error == "reservation_missing" {
		writeJSON(w, 404, map[string]string{"error": response.Error})
		return
	}
	if err != nil || response.ReservationOutcome == nil {
		writeJSON(w, 503, map[string]string{"error": "reservations_unavailable"})
		return
	}
	out := response.ReservationOutcome
	code := http.StatusOK
	if req.ReservationCommit != nil && out.Stage != "confirmed" {
		code = http.StatusConflict
	}
	writeJSON(w, code, out)
}
