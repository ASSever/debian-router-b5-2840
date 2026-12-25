package main

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
)

func TestSerialHTTPRestrictions(t *testing.T) {
	db, password := newAdministratorDB(t)
	if err := admin.ChangePassword(t.Context(), db, password, rand.Text()); err != nil {
		t.Fatal(err)
	}
	token, err := authsession.Create(t.Context(), db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a := &api{db: db, now: time.Now}
	const origin = "https://router.test"
	for _, tc := range []struct {
		body, source string
		signedIn     bool
		want         int
	}{
		{"{}", origin, false, 401},
		{"{}", "", true, 403},
		{"{}", "https://other.test", true, 403},
		{`{"port":"ttyS0"}`, origin, true, 400},
		{`{"port":"ttyS2","confirmed":true}`, origin, true, 400},
		{`{"port":"/dev/ttyS1","confirmed":true}`, origin, true, 400},
		{`{"port":"ttyS1","confirmed":true,"timeout":1}`, origin, true, 400},
		{`{"port":"ttyS1","confirmed":true,"frame":"private"}`, origin, true, 400},
		{`{"port":"ttyS1","confirmed":true}` + strings.Repeat(" ", 129), origin, true, 400},
	} {
		r := httptest.NewRequest(http.MethodPost, origin+"/api/diagnostics/rs232", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", tc.source)
		if tc.signedIn {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		}
		w := httptest.NewRecorder()
		a.serialDiagnostics(w, r)
		if w.Code != tc.want || strings.Contains(w.Body.String(), "private") {
			t.Fatalf("HTTP %d, want %d", w.Code, tc.want)
		}
	}
}
