package main

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

// No multipart parsing, file names, automatic decompression or sniffing.
func fileFormat(r *http.Request) string {
	if len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		return ""
	}
	kind, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8")) {
		return ""
	}
	switch kind {
	case "application/json":
		return "json"
	case "application/yaml":
		return "yaml"
	}
	return ""
}

func (a *api) validateConfiguration(w http.ResponseWriter, r *http.Request) {
	a.serveValidation(w, r, readConfigurationSources)
}

func (a *api) serveValidation(w http.ResponseWriter, r *http.Request, read readSources) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	r.Header.Set("X-Router-Passive", "1")
	fail := func(status int, code string) { writeJSON(w, status, map[string]string{"error": code}) }
	if len(r.Header.Values("Origin")) != 1 || !sameOrigin(r) || r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		fail(403, "origin_rejected")
		return
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(400, "invalid_validation_request")
		return
	}
	format := fileFormat(r)
	if format == "" {
		fail(415, "unsupported_format")
		return
	}
	if r.ContentLength > portable.Limit {
		fail(413, "document_too_large")
		return
	}
	status, payload := a.reviewFile(r.Context(), r.Body, format, read)
	if !a.authorizeAdministrator(w, r) {
		return
	}
	writeJSON(w, status, payload)
}

// Bound uploads and exports together. Release the slot before a slow
// response write. Acquisition of the target never sees the file contents.
func (a *api) reviewFile(ctx context.Context, body io.Reader, format string, read readSources) (int, any) {
	failure := func(status int, code string) (int, any) { return status, map[string]string{"error": code} }
	select {
	case exportSlot <- struct{}{}:
		defer func() { <-exportSlot }()
	default:
		return failure(409, "configuration_busy")
	}
	raw, err := io.ReadAll(io.LimitReader(body, portable.Limit+1))
	defer clear(raw)
	if err != nil {
		return failure(400, "configuration_read_failed")
	}
	if len(raw) > portable.Limit {
		return failure(413, "document_too_large")
	}
	candidate := portable.Inspect(raw, format)
	if result, failed := candidate.SyntaxFailure(); failed {
		return 400, result
	}
	target, err := collectConfiguration(ctx, a.db, read)
	if errors.Is(err, errSnapshotBusy) {
		return failure(409, "configuration_changed")
	}
	if err != nil {
		return failure(503, "configuration_unavailable")
	}
	_, result := candidate.ValidateAgainst(target)
	if !result.Valid {
		return 422, result
	}
	return 200, result
}
