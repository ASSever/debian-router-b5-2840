package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/metrics"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

var packageVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-step[0-9]{2,3}-[0-9]{8}-[0-9]{4}-r[0-9]+|-rc\.[1-9][0-9]{0,8})?$`)

func readPackageVersion(executable string) string {
	file, err := os.Open(filepath.Join(filepath.Dir(executable), "VERSION"))
	if err != nil {
		return ""
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 97))
	version := strings.TrimSpace(string(data))
	if err != nil || len(data) > 96 || !packageVersionPattern.MatchString(version) {
		return ""
	}
	return version
}

func withDashboard(handler http.Handler, db *sql.DB, store *metrics.Store, version string) http.Handler {
	a := &api{db: db, now: time.Now}
	mux := http.NewServeMux()
	mux.Handle("GET /api/ddns", securityHeaders(requireHTTPS(http.HandlerFunc(a.ddnsPanel))))
	mux.Handle("PUT /api/ddns", securityHeaders(requireHTTPS(http.HandlerFunc(a.ddnsPanel))))
	mux.Handle("GET /api/mqtt", securityHeaders(requireHTTPS(http.HandlerFunc(a.mqttPanel))))
	mux.Handle("PUT /api/mqtt", securityHeaders(requireHTTPS(http.HandlerFunc(a.mqttPanel))))
	mux.Handle("GET /api/containers", securityHeaders(requireHTTPS(http.HandlerFunc(a.containers))))
	mux.Handle("GET /api/services", securityHeaders(requireHTTPS(http.HandlerFunc(a.serviceRegistry))))
	mux.Handle("POST /api/services", securityHeaders(requireHTTPS(http.HandlerFunc(a.changeService))))
	mux.Handle("PUT /api/monitor", securityHeaders(requireHTTPS(http.HandlerFunc(a.changeMonitor))))
	mux.Handle("GET /api/monitor", securityHeaders(requireHTTPS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !a.authorizeAdministrator(w, r) {
			return
		}
		response, err := privilegedagent.SendRequest(r.Context(), agentSocketPath(), "monitor-status")
		if err != nil || response.Monitor == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "monitor_unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, response.Monitor)
	}))))
	mux.Handle("GET /api/dashboard/history", a.history(store))
	mux.Handle("GET /api/dashboard/overview", a.overview(store, version))
	mux.Handle("GET /api/dashboard", securityHeaders(requireHTTPS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !a.authorizeAdministrator(w, r) {
			return
		}
		if store == nil || !store.Available() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "dashboard_unavailable"})
			return
		}
		recent, err := store.Recent(r.Context(), 60)
		if err != nil {
			log.Printf("read metrics history: %v", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "dashboard_unavailable"})
			return
		}
		stale := len(recent) != 0 && time.Since(recent[len(recent)-1].At) > 3*metrics.Interval
		writeJSON(w, http.StatusOK, struct {
			Version string          `json:"version,omitempty"`
			Stale   bool            `json:"stale"`
			Points  []metrics.Point `json:"points"`
		}{Version: version, Stale: stale, Points: recent})
	}))))
	mux.Handle("/", handler)
	return mux
}

func (a *api) history(store *metrics.Store) http.Handler {
	return securityHeaders(requireHTTPS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !a.authorizeAdministrator(w, r) {
			return
		}
		invalid := func() { writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_history_range"}) }
		if len(r.URL.RawQuery) > 128 {
			invalid()
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q) != 3 {
			invalid()
			return
		}
		var values [3]int64
		for i, key := range []string{"from", "to", "step"} {
			if len(q[key]) != 1 {
				invalid()
				return
			}
			values[i], err = strconv.ParseInt(q.Get(key), 10, 64)
			if err != nil {
				invalid()
				return
			}
		}
		if store == nil || !store.Available() {
			writeJSON(w, 503, map[string]string{"error": "dashboard_unavailable"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		history, err := store.History(ctx, values[0], values[1], values[2])
		switch {
		case errors.Is(err, metrics.ErrRange):
			invalid()
		case errors.Is(err, metrics.ErrBudget):
			writeJSON(w, 422, map[string]string{"error": "history_budget"})
		case err != nil:
			writeJSON(w, 503, map[string]string{"error": "dashboard_unavailable"})
		default:
			writeJSON(w, 200, history)
		}
	})))
}
