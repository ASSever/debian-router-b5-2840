package main

import (
	"database/sql"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/metrics"
)

var packageVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-step[0-9]{2,3}-[0-9]{8}-[0-9]{4}-r[0-9]+)?$`)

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
