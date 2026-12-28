package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReservationPreviewBoundaries(t *testing.T) {
	db, cookie := newNetworkReadSession(t)
	a := newAPIWithRegistry(db, nil).owner
	before := validationChanges(t, db)
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"items":[]}`, 401}, {`{"items":[]}`, 403}, {`{"items":[]}`, 415}, {strings.Repeat("x", reservationBatchLimit+1), 413},
		{`{"items":[],"items":[]}`, 400}, {`{"Items":[]}`, 400}, {`{"items":null}`, 400}, {`{"mode":"replace","items":[]}`, 400},
		{`{"items":[],"zone":"private-marker"}`, 400}, {`{"items":[]}{}`, 400}, {`{"items":[{"mac":false}]}`, 400},
	} {
		r := httptest.NewRequest("POST", "https://router.test/api/network/lan/reservations/preview", strings.NewReader(tc.body))
		if tc.status != 401 {
			r.AddCookie(cookie)
		}
		if tc.status != 403 {
			r.Header.Set("Origin", "https://router.test")
		}
		if tc.status != 415 {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		a.previewReservations(w, r)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "private-marker") {
			t.Fatalf("got %d want %d", w.Code, tc.status)
		}
	}
	if validationChanges(t, db) != before {
		t.Fatal("preview touched database")
	}
}
