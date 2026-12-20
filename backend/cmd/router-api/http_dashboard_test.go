package main

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/metrics"
)

func TestDashboardServesStoredMeasurementsToAdministrator(t *testing.T) {
	db, password := newAdministratorDB(t)
	store, err := metrics.Open(t.Context(), filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const version = "0.1.0-step59-20261205-1200-r67"
	handler := withDashboard(newAPI(db), db, store, version)

	request := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/dashboard", nil)
		r.TLS = &tls.ConnectionState{}
		if token != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if got := request("").Code; got != http.StatusUnauthorized {
		t.Fatalf("anonymous status = %d", got)
	}
	if err := admin.ChangePassword(t.Context(), db, password, "Dashboard fixture administrator"); err != nil {
		t.Fatal(err)
	}
	token, err := authsession.Create(t.Context(), db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	zero := 0.0
	point := metrics.Point{At: time.Now().Add(-5 * time.Minute), TrafficAvailable: true,
		Interfaces: []metrics.TrafficRate{{Name: "enp2s0", RX: &zero}}}
	if err := store.Save(t.Context(), point); err != nil {
		t.Fatal(err)
	}
	got := request(token)
	var data struct {
		Version string
		Stale   bool
		Points  []metrics.Point
	}
	if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &data) != nil || data.Version != version || !data.Stale || len(data.Points) != 1 {
		t.Fatalf("unexpected dashboard response: %d %s", got.Code, got.Body)
	}
	rate := data.Points[0].Interfaces[0]
	if rate.Name != "enp2s0" || rate.RX == nil || *rate.RX != 0 || rate.TX != nil {
		t.Fatalf("unexpected stored rate: %+v", rate)
	}
}

func TestReadPackageVersion(t *testing.T) {
	dir := t.TempDir()
	executable := filepath.Join(dir, "router-api")
	if got := readPackageVersion(executable); got != "" {
		t.Fatalf("missing version: %q", got)
	}
	for _, test := range []struct{ input, want string }{
		{"0.1.0-step59-20261205-1200-r67\n", "0.1.0-step59-20261205-1200-r67"},
		{"0.1.0-step100-20261219-1200-r109", "0.1.0-step100-20261219-1200-r109"},
		{"0.1.0-step1000-20261219-1200-r109", ""},
		{"unrecognized\n", ""},
	} {
		if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte(test.input), 0600); err != nil {
			t.Fatal(err)
		}
		if got := readPackageVersion(executable); got != test.want {
			t.Errorf("version %q = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestHistoryEndpoint(t *testing.T) {
	db, p := newAdministratorDB(t)
	if err := admin.ChangePassword(t.Context(), db, p, "History fixture administrator"); err != nil {
		t.Fatal(err)
	}
	token, e := authsession.Create(t.Context(), db, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	store, e := metrics.Open(t.Context(), filepath.Join(t.TempDir(), "history.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	h := withDashboard(newAPI(db), db, store, "")
	for _, test := range []struct {
		query  string
		auth   bool
		status int
	}{
		{"", false, 401}, {"", true, 400}, {"from=0&to=60&step=30", true, 200},
		{"from=1&to=60&step=30", true, 400}, {"from=0&to=60&step=30&step=30", true, 400},
		{"from=0&to=999999999&step=30", true, 400},
	} {
		r := httptest.NewRequest("GET", "https://localhost/api/dashboard/history?"+test.query, nil)
		if test.auth {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != test.status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(w.Code, test)
		}
	}
}
