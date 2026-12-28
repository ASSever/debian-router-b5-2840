package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/configplan"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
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

func (a *api) compareConfiguration(w http.ResponseWriter, r *http.Request) {
	a.serveInspection(w, r, readConfigurationSources, true)
}

func (a *api) serveValidation(w http.ResponseWriter, r *http.Request, read readSources) {
	a.serveInspection(w, r, read, false)
}

type comparisonRequest struct {
	session, receipt string
	preflight        bool
	readiness        string
}

// This header is advisory and never grants write authority. A missing
// answer (including on older servers) keeps the panel read-only.
func fileReadiness(ctx context.Context, doc portable.Document, base [32]byte, expires int64) string {
	data, err := json.Marshal(doc.Canonical())
	if err != nil || len(data) > portable.Limit {
		return "unsupported"
	}
	reply, err := agent.SendFile(ctx, agentSocketPath(), agent.FileCommand{
		Action: "preview", Document: data, Base: hex.EncodeToString(base[:]), Expires: expires,
	})
	if err == nil {
		switch reply.Error {
		case "":
			if reply.FileStatus != nil && reply.FileStatus.Stage == "ready" {
				return "ready"
			}
		case "unsupported_change":
			return "unsupported"
		case "preview_stale":
			return "stale"
		}
	}
	return "unavailable"
}

var previewTag = regexp.MustCompile(`^"p1\.[0-9]{1,19}\.[0-9a-f]{64}"$`)

func (a *api) serveInspection(w http.ResponseWriter, r *http.Request, read readSources, compare bool) {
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
	var match *comparisonRequest
	if compare {
		cookie, _ := r.Cookie(sessionCookieName) // administrator checked above
		match = &comparisonRequest{session: cookie.Value, preflight: r.TLS != nil && r.Header.Get("X-Router-Plan") == "1"}
		if values := r.Header.Values("If-Match"); len(values) != 0 {
			if len(values) != 1 || !previewTag.MatchString(values[0]) {
				fail(400, "invalid_preview_tag")
				return
			}
			match.receipt = strings.Trim(values[0], "\"")
		}
	}
	status, payload := a.reviewFile(r.Context(), r.Body, format, read, match)
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if plan, ok := payload.(configplan.FilePreview); ok {
		if match != nil && match.readiness != "" {
			w.Header().Set("X-Router-Plan", match.readiness)
		}
		w.Header().Set("ETag", `"`+plan.Receipt+`"`)
	}
	writeJSON(w, status, payload)
}

// Bound uploads and exports together. Release the slot before a slow
// response write. Acquisition of the target never sees the file contents.
func (a *api) reviewFile(ctx context.Context, body io.Reader, format string, read readSources, match *comparisonRequest) (int, any) {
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
	doc, result := candidate.ValidateAgainst(target.document)
	if !result.Valid {
		return 422, result
	}
	if match == nil {
		return 200, result
	}
	preview, err := a.plans.PreviewFile(target.document, doc, target.generation, match.session, match.receipt, a.now())
	if errors.Is(err, configplan.ErrStale) {
		return http.StatusPreconditionFailed, struct {
			Error   string                 `json:"error"`
			Preview configplan.FilePreview `json:"preview"`
		}{"preview_stale", preview}
	}
	if err != nil {
		return failure(503, "configuration_unavailable")
	}
	if match.preflight && len(preview.Rows) > 0 {
		match.readiness = fileReadiness(ctx, doc, target.generation, preview.ExpiresAt.Unix())
	}
	return 200, preview
}
