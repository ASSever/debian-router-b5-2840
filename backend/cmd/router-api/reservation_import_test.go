package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReservationFileAccess(t *testing.T) {
	db, cookie := newNetworkReadSession(t)
	a := newAPIWithRegistry(db, nil).owner
	before := validationChanges(t, db)
	for _, tc := range []struct {
		body, media string
		code        int
	}{
		{"items: []", "application/yaml", 200}, {`{"items":[]}`, "application/json", 200},
		{"items: []", "text/plain", 415}, {"items: []", "application/yaml", 401}, {"items: []", "application/yaml", 403},
		{strings.Repeat("x", 2<<20+1), "application/yaml", 413}, {`{"items":[],"private-marker":true}`, "application/json", 400},
	} {
		r := httptest.NewRequest("POST", "https://router.test/api/network/lan/reservations/import", strings.NewReader(tc.body))
		if tc.code != 401 {
			r.AddCookie(cookie)
		}
		r.Header.Set("Content-Type", tc.media)
		if tc.code != 403 {
			r.Header.Set("Origin", "https://router.test")
		}
		w := httptest.NewRecorder()
		a.importReservations(w, r)
		if w.Code != tc.code || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "private-marker") {
			t.Fatal(tc.code, w.Code)
		}
	}
	if validationChanges(t, db) != before {
		t.Fatal("import touched database")
	}
}
