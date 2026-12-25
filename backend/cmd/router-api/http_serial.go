package main

import (
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

var serialGate probeGate

func (a *api) serialDiagnostics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	post := r.Method == http.MethodPost
	if post {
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
	list := privilegedagent.Request{Operation: "serial-list"}
	request := list
	if post {
		var q privilegedagent.SerialProbe
		if r.Header.Get("Content-Type") != "application/json" || decodeLimitedJSON(w, r, &q, 128) != nil || !q.Valid() {
			fail(400, "invalid_request")
			return
		}
		if status := serialGate.enter(time.Now()); status != 0 {
			fail(status, "busy")
			return
		}
		defer serialGate.leave()
		inventory, err := privilegedagent.SendLAN(r.Context(), agentSocketPath(), list)
		if err != nil || inventory.Error != "" || inventory.Serial == nil {
			fail(503, "unavailable")
			return
		}
		ready := false
		for _, p := range inventory.Serial.Ports {
			if p.Name == q.Port && p.State == "ready" {
				ready = true
			}
		}
		if !ready {
			fail(409, "busy")
			return
		}
		request = privilegedagent.Request{Operation: "serial-loopback", Serial: &q}
	}
	res, err := privilegedagent.SendLAN(r.Context(), agentSocketPath(), request)
	if r.Context().Err() != nil {
		fail(499, "cancelled")
		return
	}
	if res.Error == "rate_limit" || res.Error == "busy" {
		fail(429, "busy")
		return
	}
	if err != nil || res.Error != "" || res.Serial == nil {
		fail(503, "unavailable")
		return
	}
	if post && res.Serial.Result != "matched" {
		switch res.Serial.Result {
		case "busy":
			fail(409, "busy")
		case "timeout", "mismatch", "cancelled":
			fail(422, res.Serial.Result)
		default:
			fail(503, "unavailable")
		}
		return
	}
	writeJSON(w, 200, res.Serial)
}
