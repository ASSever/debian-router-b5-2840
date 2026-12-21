package main

import (
	"context"
	"net/http"
	"os"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) systemPanel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int, code string) { writeJSON(w, status, map[string]string{"error": code}) }
	req := privilegedagent.Request{Operation: "system-info"}
	if r.Method == "POST" {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		var body struct {
			privilegedagent.SystemChange
			Password string `json:"password"`
			Confirm  bool   `json:"confirm"`
		}
		if r.URL.RawQuery != "" || decodeLimitedJSON(w, r, &body, 2048) != nil || !body.Confirm || !body.Valid() {
			fail(400, "invalid_system_change")
			return
		}
		if !a.admitPasswordCheck(w, r, 1) {
			return
		}
		_, err := admin.Verify(r.Context(), a.db, body.Password)
		a.passwords.release()
		if err != nil {
			fail(403, "system_auth_failed")
			return
		}
		if !a.authorizeAdministrator(w, r) {
			return
		}
		req = privilegedagent.Request{Operation: "system-change", SystemChange: &body.SystemChange}
	} else {
		if !a.authorizeAdministrator(w, r) {
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fail(400, "invalid_request")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	res, err := privilegedagent.SendLAN(ctx, agentSocketPath(), req)
	if err == nil && res.System != nil {
		if exe, err := os.Executable(); err == nil {
			res.System.APIVersion = readPackageVersion(exe)
		}
		status := 200
		if req.SystemChange != nil && req.SystemChange.Action == "reboot" {
			status = 202
		}
		writeJSON(w, status, res.System)
		return
	}
	switch res.Error {
	case "system_changed", "system_busy":
		fail(409, res.Error)
	case "system_locked":
		fail(403, res.Error)
	case "system_rolled_back", "system_restore_failed":
		fail(503, res.Error)
	default:
		fail(503, "system_unavailable")
	}
}
