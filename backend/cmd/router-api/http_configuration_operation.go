package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

const fileApplyRoute = "/api/config/apply"
const fileStatusRoute = "/api/config/operation"
const fileConfirmRoute = "/api/config/confirm"
const fileCancelRoute = "/api/config/cancel"

// Only these handlers transfer lock acquisition to the coordinator.
// Re-entering the API directory lock would deadlock with the worker.
func coordinatedWrite(r *http.Request) bool {
	return r.Method == "POST" && (r.URL.Path == fileApplyRoute || r.URL.Path == fileConfirmRoute || r.URL.Path == fileCancelRoute)
}

type fileForm struct {
	Password       string `json:"password"`
	Confirm        bool   `json:"confirm"`
	Format         string `json:"format,omitempty"`
	Document       string `json:"document,omitempty"`
	ID             string `json:"id,omitempty"`
	Proof          string `json:"proof,omitempty"`
	ClientVerified bool   `json:"client_verified,omitempty"`
}

func readFileForm(r *http.Request) (fileForm, bool) {
	var f fileForm
	limit := int64(4096)
	if r.URL.Path == fileApplyRoute {
		limit += 6 * portable.Limit
	}
	if fileFormat(r) != "json" || r.ContentLength > limit {
		return f, false
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	defer clear(data)
	if err != nil || int64(len(data)) > limit || !jsontext.Value(data).IsValid() || json.Unmarshal(data, &f) != nil || !f.Confirm || len(f.Password) == 0 || len(f.Password) > 1024 {
		return f, false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || fields["confirm"] == nil || fields["password"] == nil {
		return f, false
	}
	switch r.URL.Path {
	case fileApplyRoute:
		return f, len(fields) == 4 && fields["format"] != nil && fields["document"] != nil && (f.Format == "json" || f.Format == "yaml") && len(f.Document) > 0 && len(f.Document) <= portable.Limit
	case fileConfirmRoute:
		return f, len(fields) == 5 && fields["id"] != nil && fields["proof"] != nil && fields["client_verified"] != nil && f.ClientVerified && agent.ValidRestoreID(f.ID) && len(f.Proof) == 64
	case fileCancelRoute:
		return f, len(fields) == 3 && fields["id"] != nil && agent.ValidRestoreID(f.ID)
	}
	return f, false
}

func fileDigestOf(values ...any) string {
	h := sha256.New()
	for _, v := range values {
		if json.NewEncoder(h).Encode(v) != nil {
			return ""
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Use the TLS socket selected by the LAN listener. Neither Host nor a
// forwarded address is admissible as evidence of the management route.
func fileIngress(r *http.Request) (gateway, connection string) {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok || r.TLS == nil {
		return "", ""
	}
	connection = fileDigestOf(local.String(), r.RemoteAddr)
	a, err := netip.ParseAddrPort(local.String())
	if err == nil && a.Addr().Is4() && !a.Addr().IsLoopback() && fmt.Sprint(a.Port()) == network.LANPort && strings.EqualFold(r.TLS.ServerName, network.LANHostname) {
		gateway = a.Addr().String()
	}
	return
}

func (a *api) configurationOperation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fail := func(status int, code string) { writeJSON(w, status, map[string]string{"error": code}) }
	r.Header.Set("X-Router-Passive", "1")
	if r.TLS == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Origin")) > 1 || (r.Method != "GET" || len(r.Header.Values("Origin")) != 0) && !sameOrigin(r) || (r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin") {
		fail(403, "origin_rejected")
		return
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	cookie, _ := r.Cookie(sessionCookieName)
	gateway, conn := fileIngress(r)
	var q agent.FileCommand
	switch r.URL.Path {
	case fileStatusRoute:
		id := r.Header.Get("X-Router-Operation")
		if len(r.Header.Values("X-Router-Operation")) > 1 || id != "" && !agent.ValidRestoreID(id) {
			fail(400, "invalid_operation")
			return
		}
		q = agent.FileCommand{Action: "status", ID: id}
	case fileApplyRoute, fileConfirmRoute, fileCancelRoute:
		form, ok := readFileForm(r)
		if !ok || conn == "" {
			fail(400, "invalid_operation")
			return
		}
		if !a.verifyAgain(w, r, form.Password) {
			return
		}
		switch r.URL.Path {
		case fileApplyRoute:
			w.Header().Set("Connection", "close")
			var status int
			var code string
			q, status, code = a.fileApplication(r, cookie.Value, conn, form)
			if status != 0 {
				fail(status, code)
				return
			}
		case fileConfirmRoute:
			if gateway == "" || !hmac.Equal([]byte(form.Proof), []byte(a.plans.FileReadback(cookie.Value, form.ID, gateway))) {
				fail(409, "readback_required")
				return
			}
			q = agent.FileCommand{Action: "confirm", ID: form.ID, Gateway: gateway, Connection: conn}
		case fileCancelRoute:
			q = agent.FileCommand{Action: "cancel", ID: form.ID}
		}
	default:
		fail(400, "invalid_operation")
		return
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	reply, err := agent.SendFile(r.Context(), agentSocketPath(), q)
	if err != nil {
		fail(503, "operation_unknown")
		return
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if reply.Error != "" || reply.FileStatus == nil {
		switch reply.Error {
		case "configuration_busy", "readback_required":
			fail(409, reply.Error)
		case "operation_missing":
			fail(404, reply.Error)
		case "preview_stale":
			fail(412, reply.Error)
		case "unsupported_change":
			fail(422, reply.Error)
		default:
			fail(503, "operation_unknown")
		}
		return
	}
	result := reply.FileStatus
	var proof string
	if q.Action == "status" && result.Verified && result.Stage == "waiting" && gateway != "" && gateway == result.Gateway {
		proof = a.plans.FileReadback(cookie.Value, result.ID, gateway)
	}
	status := 200
	if r.URL.Path == fileApplyRoute && result.Stage == "waiting" {
		status = 202
	}
	if q.Action == "confirm" && result.Stage != "confirmed" || q.Action == "cancel" && result.Stage != "rolled-back" && result.Stage != "cancelled" {
		status = 409
	}
	writeJSON(w, status, struct {
		*agent.FileStatus
		Proof string `json:"proof,omitempty"`
		Panel string `json:"panel"`
	}{result, proof, "https://" + network.LANHostname + ":" + network.LANPort + "/"})
}

// Look up an exact replay before reading the possibly already changed
// target. An expired tag can retrieve an old result, never authorize writes.
func (a *api) fileApplication(r *http.Request, session, conn string, f fileForm) (agent.FileCommand, int, string) {
	var empty agent.FileCommand
	tags := r.Header.Values("If-Match")
	if len(tags) == 0 {
		return empty, 428, "preview_required"
	}
	if len(tags) != 1 || !previewTag.MatchString(tags[0]) {
		return empty, 400, "invalid_preview_tag"
	}
	tag := strings.Trim(tags[0], "\"")
	raw := []byte(f.Document)
	defer clear(raw)
	decode := portable.Decode
	if f.Format == "yaml" {
		decode = portable.DecodeYAML
	}
	candidate, err := decode(raw)
	if err != nil {
		return empty, 422, "invalid_document"
	}
	key := fileDigestOf("file-retry-v1", session, tag, candidate.Canonical())
	lookup := agent.FileCommand{Action: "lookup", Key: key}
	found, err := agent.SendFile(r.Context(), agentSocketPath(), lookup)
	if err != nil {
		return empty, 503, "operation_unknown"
	}
	if found.FileStatus != nil {
		return lookup, 0, ""
	}
	if found.Error == "configuration_busy" {
		return empty, 409, "configuration_busy"
	}
	if found.Error != "operation_missing" {
		return empty, 503, "operation_unknown"
	}
	select {
	case exportSlot <- struct{}{}:
		defer func() { <-exportSlot }()
	default:
		return empty, 409, "configuration_busy"
	}
	ctx, done := context.WithTimeout(r.Context(), 18*time.Second)
	defer done()
	target, err := collectConfiguration(ctx, a.db, readConfigurationSources)
	if errors.Is(err, errSnapshotBusy) {
		return empty, 409, "configuration_busy"
	}
	if err != nil {
		return empty, 503, "configuration_unavailable"
	}
	doc, v := portable.Inspect(raw, f.Format).ValidateAgainst(target.document)
	if !v.Valid {
		return empty, 422, "invalid_document"
	}
	preview, err := a.plans.PreviewFile(target.document, doc, target.generation, session, tag, a.now())
	if err != nil {
		return empty, 412, "preview_stale"
	}
	data, err := json.Marshal(doc.Canonical())
	if err != nil || len(data) > portable.Limit || len(preview.Rows) == 0 {
		return empty, 422, "unsupported_change"
	}
	return agent.FileCommand{Action: "apply", Key: key, Document: data, Connection: conn, Expires: preview.ExpiresAt.Unix(), Base: hex.EncodeToString(target.generation[:])}, 0, ""
}
