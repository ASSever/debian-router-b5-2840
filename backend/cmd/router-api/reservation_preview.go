package main

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

const reservationBatchLimit = 32 << 10

func (a *api) previewReservations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	r.Header.Set("X-Router-Passive", "1")
	fail := func(status int, code string) { writeJSON(w, status, map[string]string{"error": code}) }
	if len(r.Header.Values("Origin")) != 1 || !sameOrigin(r) || r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		fail(403, "origin_rejected")
		return
	}
	if !a.authorizeAdministrator(w, r) {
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
	b, err := portable.DecodeReservationBatch(raw)
	if err != nil {
		fail(400, "invalid_reservation_batch")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "reservation-preview", ReservationBatch: &b})
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if response.Error == "reservation_changed" {
		fail(409, "reservation_changed")
		return
	}
	if err != nil || response.ReservationPreview == nil {
		fail(503, "reservations_unavailable")
		return
	}
	status := http.StatusOK
	if !response.ReservationPreview.Valid {
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, status, response.ReservationPreview)
}
