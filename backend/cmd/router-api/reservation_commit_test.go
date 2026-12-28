package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReservationCommitBoundaries(t *testing.T) {
	db, cookie := newNetworkReadSession(t)
	a := newAPIWithRegistry(db, nil).owner
	body := `{"id":"` + strings.Repeat("a", 48) + `","revision":"` + strings.Repeat("f", 64) + `","batch":{"expected_zone":"lan0","items":[]}}`
	path := "https://router.test/api/network/lan/reservations/batch"
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"login", body, 401}, {"missing", body, 403}, {"duplicate-origin", body, 403}, {"cross-site", body, 403}, {"format", body, 415},
		{"size", strings.Repeat("x", reservationBatchLimit+1), 413}, {"query", body, 400},
		{"extra", body + "{}", 400}, {"field", strings.Replace(body, "items", "Items", 1), 400},
		{"duplicate", strings.Replace(body, `"items"`, `"items":[],"items"`, 1), 400},
		{"target", strings.Replace(body, `"items"`, `"target":{"address":"192.0.2.1/24"},"items"`, 1), 400},
		{"private", strings.Replace(body, "lan0", "private-marker-extra", 1), 400},
		{"null", strings.Replace(body, "[]", "null", 1), 400}, {"zone", strings.Replace(body, "lan0", "", 1), 400},
	} {
		r := httptest.NewRequest("POST", path, strings.NewReader(tc.body))
		if tc.name != "login" {
			r.AddCookie(cookie)
		}
		if tc.name != "missing" {
			r.Header.Set("Origin", "https://router.test")
		}
		if tc.name == "duplicate-origin" {
			r.Header.Add("Origin", "https://router.test")
		}
		if tc.name == "cross-site" {
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		if tc.name == "query" {
			r.URL.RawQuery = "unsafe"
		}
		if tc.name != "format" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		a.commitReservations(w, r)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "private-marker") {
			t.Fatal(tc.name, w.Code)
		}
	}
	for _, query := range []string{"", "?id=garbage", "?id=" + strings.Repeat("a", 48) + "&id=a"} {
		r := httptest.NewRequest("GET", path+query, nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		a.administratorRead(a.reservationResult)(w, r)
		if w.Code != 400 {
			t.Fatal("invalid query", w.Code)
		}
	}
}
