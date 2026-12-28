package main

import (
	"io"
	"net/http"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

// The imported file can contain unrelated private settings. Return only
// typed reservation fields. Never include a filename or raw error text.
func (a *api) importReservations(w http.ResponseWriter, r *http.Request) {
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
	format := fileFormat(r)
	if format == "" {
		fail(415, "unsupported_format")
		return
	}
	select {
	case exportSlot <- struct{}{}:
		defer func() { <-exportSlot }()
	default:
		fail(409, "configuration_busy")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, portable.Limit+1))
	defer clear(raw)
	if err != nil {
		fail(400, "invalid_reservation_batch")
		return
	}
	if len(raw) > portable.Limit {
		fail(413, "document_too_large")
		return
	}
	b, err := portable.ExtractReservations(raw, format)
	if err != nil {
		fail(400, "invalid_reservation_batch")
		return
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, b)
}
