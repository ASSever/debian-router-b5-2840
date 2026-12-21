package main

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) diagnosticReport(read func(context.Context) *privilegedagent.DiagnosticSnapshot) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !a.authorizeAdministrator(w, r) {
			return
		}
		snapshot := read(r.Context())
		if snapshot == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "diagnostic_report_unavailable"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="router-failure-report.json"`)
		related := a.journalContext(r.Context(), 1440)
		snapshot.Partial = snapshot.Partial || snapshot.JournalStatus != "available" || related.Unavailable
		report := struct {
			Context       journalContext `json:"context"`
			SchemaVersion int            `json:"schema_version"`
			GeneratedAt   time.Time      `json:"generated_at"`
			*privilegedagent.DiagnosticSnapshot
		}{related, 1, a.now().UTC(), snapshot}
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(report)
	}
}

func readAgentDiagnostics(ctx context.Context) *privilegedagent.DiagnosticSnapshot {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	response, err := privilegedagent.SendRequest(ctx, agentSocketPath(), "diagnostic-report")
	if err != nil || response.Error != "" {
		return nil
	}
	return response.Diagnostic
}

type revisionPoint struct {
	At     time.Time `json:"at"`
	Before int64     `json:"before"`
	After  int64     `json:"after"`
}
type journalContext struct {
	Revision    *int64          `json:"revision"`
	Changes     []revisionPoint `json:"changes"`
	Unavailable bool            `json:"unavailable"`
}

// Expose numbers and timestamps only. Proximity does not establish a cause.
func (a *api) journalContext(ctx context.Context, minutes int) journalContext {
	now := a.now().UTC()
	out := journalContext{Changes: []revisionPoint{}}
	cfg, err := desiredstate.Read(ctx, a.db)
	if err == nil {
		out.Revision = &cfg.Revision
	} else {
		out.Unavailable = true
	}
	recent, err := database.ReadAudit(ctx, a.db, now, 0, 100)
	if err != nil {
		out.Unavailable = true
		return out
	}
	for _, e := range recent {
		if e.Before != nil && e.After != nil && *e.Before != *e.After && !e.Time.Before(now.Add(-time.Duration(minutes)*time.Minute)) && !e.Time.After(now) {
			out.Changes = append(out.Changes, revisionPoint{e.Time, *e.Before, *e.After})
			if len(out.Changes) == 8 {
				break
			}
		}
	}
	return out
}

var journalGate probeGate

func (a *api) journal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "POST" {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
	} else if !a.authorizeAdministrator(w, r) {
		return
	}
	fail := func(status int, code string) { writeJSON(w, status, map[string]string{"error": code}) }
	if r.URL.RawQuery != "" {
		fail(400, "invalid_journal")
		return
	}
	if r.Method == "GET" {
		writeJSON(w, 200, privilegedagent.JournalUnits())
		return
	}
	var q privilegedagent.JournalQuery
	if decodeLimitedJSON(w, r, &q, 1024) != nil || !q.Valid() {
		fail(400, "invalid_journal")
		return
	}
	if journalGate.enter(time.Now()) != 0 {
		w.Header().Set("Retry-After", "2")
		fail(429, "journal_busy")
		return
	}
	defer journalGate.leave()
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "journal-page", Journal: &q})
	if response.Error == "journal_changed" {
		fail(409, response.Error)
		return
	}
	if err != nil || response.Journal == nil {
		fail(503, "journal_unavailable")
		return
	}
	related := a.journalContext(ctx, q.Minutes)
	response.Journal.Partial = response.Journal.Partial || related.Unavailable
	writeJSON(w, 200, struct {
		*privilegedagent.JournalPage
		Context     journalContext `json:"context"`
		GeneratedAt time.Time      `json:"generated_at"`
	}{response.Journal, related, a.now().UTC()})
}
