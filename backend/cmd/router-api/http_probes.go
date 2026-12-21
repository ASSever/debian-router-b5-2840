package main

import (
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
)

const diagnosticTargets = "/etc/debian-router-diagnostics.json"

type probeGate struct {
	mu      sync.Mutex
	running bool
	next    time.Time
}

func (g *probeGate) enter(now time.Time) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.running {
		return http.StatusConflict
	}
	if now.Before(g.next) {
		return http.StatusTooManyRequests
	}
	g.running = true
	g.next = now.Add(2 * time.Second)
	return 0
}
func (g *probeGate) leave() { g.mu.Lock(); g.running = false; g.mu.Unlock() }

var diagnosticsGate probeGate

func (a *api) interactive(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
	} else if !a.authorizeAdministrator(w, r) {
		return
	}
	fail := func(status int, code string) { writeJSON(w, status, map[string]string{"error": code}) }
	if r.URL.RawQuery != "" {
		fail(400, "invalid_request")
		return
	}
	list, err := monitor.Endpoints(diagnosticTargets)
	if err != nil {
		fail(503, "diagnostics_unavailable")
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 200, list)
		return
	}
	var q monitor.Request
	if decodeLimitedJSON(w, r, &q, 1024) != nil || !q.Allowed(list) {
		fail(400, "invalid_probe")
		return
	}
	if status := diagnosticsGate.enter(time.Now()); status != 0 {
		w.Header().Set("Retry-After", "2")
		fail(status, "probe_busy")
		return
	}
	defer diagnosticsGate.leave()
	result := monitor.RunDiagnostic(r.Context(), q, list)
	log.Printf("diagnostic operation=%s state=%s duration_ms=%d", q.Operation, result.State, result.Duration)
	writeJSON(w, 200, result)
}
