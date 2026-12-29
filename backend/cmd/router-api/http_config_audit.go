package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
)

func (a *api) configAuditEvent(r *http.Request, action, object string) database.AuditEvent {
	cookie, _ := r.Cookie(sessionCookieName)
	session := ""
	if cookie != nil && object != "sessions" && object != "password" && object != "archive" && object != "access" && object != "backup" && object != "update" {
		digest := sha256.Sum256([]byte("router-config-audit/v1\x00" + cookie.Value))
		session = hex.EncodeToString(digest[:16])
	}
	return database.AuditEvent{Time: a.now().UTC(), Session: session, Correlation: rand.Text(), Action: action, Object: object}
}

func logAuditEvent(event database.AuditEvent) {
	log.Printf("config_audit correlation_id=%s action=%s object=%s result=%s",
		event.Correlation, event.Action, event.Object, event.Result)
}

func (a *api) persistConfigAudit(ctx context.Context, event database.AuditEvent) {
	if err := database.RecordAudit(ctx, a.db, event); err != nil {
		log.Printf("config_audit correlation_id=%s persistence_failed", event.Correlation)
		return
	}
	logAuditEvent(event)
}

func (a *api) recordConfigFailure(r *http.Request, event database.AuditEvent, result string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	event.Result = result
	if current, err := desiredstate.Read(ctx, a.db); err == nil {
		event.Before, event.After = &current.Revision, &current.Revision
	}
	a.persistConfigAudit(ctx, event)
}

type configAuditKey struct{}

type auditedResponse struct {
	http.ResponseWriter
	status        int
	authorized    bool
	sessionAction string
	vpnAction     string
}

func (result *auditedResponse) Unwrap() http.ResponseWriter { return result.ResponseWriter }

func (result *auditedResponse) WriteHeader(status int) {
	if result.status == 0 {
		result.status = status
	}
	result.ResponseWriter.WriteHeader(status)
}

// Legacy managers keep independent state ownership. Audit their observed HTTP
// outcomes without assigning the draft revision to a live configuration.
func (a *api) auditConfigAction(action, object string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		event := a.configAuditEvent(r, action, object)
		result := &auditedResponse{ResponseWriter: w}
		w.Header().Set("X-Correlation-ID", event.Correlation)
		handler(result, r.WithContext(context.WithValue(r.Context(), configAuditKey{}, result)))
		if !result.authorized {
			return
		}
		if object == "vpn" && result.vpnAction != "" {
			event.Action = result.vpnAction
		}
		if object == "sessions" && result.sessionAction != "" {
			event.Action = result.sessionAction
		}
		event.Result = "success"
		if result.status >= 400 {
			event.Result = "http_" + strconv.Itoa(result.status)
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
		defer cancel()
		a.persistConfigAudit(ctx, event)
	}
}

func (a *api) listConfigAudit(w http.ResponseWriter, r *http.Request) {
	const pageSize = 50
	var before int64
	if r.URL.RawQuery != "" {
		var err error
		before, err = strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		if err != nil || before <= 0 || r.URL.RawQuery != "before="+strconv.FormatInt(before, 10) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_audit_cursor"})
			return
		}
	}
	records, err := database.ReadAudit(r.Context(), a.db, a.now(), before, pageSize+1)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit_unavailable"})
		return
	}
	var next *int64
	if len(records) > pageSize {
		records = records[:pageSize]
		next = &records[pageSize-1].ID
	}
	writeJSON(w, http.StatusOK, struct {
		Events []database.AuditEvent `json:"events"`
		Next   *int64                `json:"next"`
	}{records, next})
}

func (a *api) exportConfigAudit(w http.ResponseWriter, r *http.Request) {
	records, err := database.ReadAudit(r.Context(), a.db, a.now(), 0, database.AuditLimit)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit_unavailable"})
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="router-audit.json"`)
	writeJSON(w, http.StatusOK, struct {
		Events []database.AuditEvent `json:"events"`
	}{records})
}
