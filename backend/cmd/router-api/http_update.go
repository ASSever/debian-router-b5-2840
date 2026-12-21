package main

import (
	"context"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) applicationUpdate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int, code string) { writeJSON(w, status, map[string]string{"error": code}) }
	req := privilegedagent.Request{Operation: "update-status"}
	if r.Method == http.MethodPost {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		var body struct {
			privilegedagent.UpdateChange
			Password string `json:"password"`
			Confirm  bool   `json:"confirm"`
		}
		if r.URL.RawQuery != "" || decodeLimitedJSON(w, r, &body, 2048) != nil || !body.Valid() || (body.Action == "install") != body.Confirm || (body.Action == "check" && body.Password != "") {
			fail(400, "invalid_update")
			return
		}
		if body.Action == "install" {
			if !a.admitPasswordCheck(w, r, 1) {
				return
			}
			_, err := admin.Verify(r.Context(), a.db, body.Password)
			a.passwords.release()
			if err != nil {
				fail(403, "update_auth_failed")
				return
			}
			if !a.authorizeAdministrator(w, r) {
				return
			}
		}
		req = privilegedagent.Request{Operation: "update-request", Update: &body.UpdateChange}
	} else {
		if !a.authorizeAdministrator(w, r) {
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fail(400, "invalid_request")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res, err := privilegedagent.SendLAN(ctx, agentSocketPath(), req)
	if err == nil && res.Update != nil {
		status := 200
		if req.Update != nil {
			status = 202
		}
		writeJSON(w, status, res.Update)
		return
	}
	switch res.Error {
	case "update_conflict":
		fail(409, res.Error)
	case "update_rate":
		w.Header().Set("Retry-After", "30")
		fail(429, res.Error)
	default:
		fail(503, "update_unavailable")
	}
}
