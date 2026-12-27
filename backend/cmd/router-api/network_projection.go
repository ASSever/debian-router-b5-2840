package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"reflect"
	"strconv"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

type appliedNetwork struct {
	Source        string                     `json:"source"`
	Complete      bool                       `json:"complete"`
	Generation    string                     `json:"generation"`
	Revision      string                     `json:"network_revision"`
	DraftRevision string                     `json:"draft_revision"`
	Ports         map[string]string          `json:"ports"`
	Observed      network.NetworkObservation `json:"observed"`
	Comparison    []portable.Comparison      `json:"comparison"`
	Document      portable.Document          `json:"document"`
}

var errNetworkBusy = errors.New("network collection in progress")

func readNetworkOwner(ctx context.Context) (*network.ConfirmedNetwork, error) {
	response, err := privilegedagent.SendRequest(ctx, agentSocketPath(), "network-projection")
	if err == nil && response.Error == "network_busy" {
		return nil, errNetworkBusy
	}
	if err == nil && response.Error == "network_pending" {
		return nil, network.ErrStaticWANPending
	}
	if err != nil || response.Status != "ok" || response.Error != "" || response.ConfirmedNetwork == nil {
		return nil, errors.New("network source unavailable")
	}
	return response.ConfirmedNetwork, nil
}

func collectNetwork(ctx context.Context, db *sql.DB, load func(context.Context) (*network.ConfirmedNetwork, error)) (appliedNetwork, string) {
	before, err := desiredstate.Read(ctx, db)
	if err != nil {
		return appliedNetwork{}, "draft_unavailable"
	}
	c, err := load(ctx)
	if errors.Is(err, errNetworkBusy) {
		return appliedNetwork{}, "network_busy"
	}
	if errors.Is(err, network.ErrStaticWANPending) {
		return appliedNetwork{}, "network_pending"
	}
	names, roleErr := roles.Runtime()
	if err != nil || c == nil || roleErr != nil || names != c.Roles || len(c.Generation) != 64 || c.Revision == "" {
		return appliedNetwork{}, "network_source_unavailable"
	}
	doc, ports, err := portable.Applied(*c)
	if err != nil {
		return appliedNetwork{}, "unsupported_network_settings"
	}
	after, err := desiredstate.Read(ctx, db)
	if err != nil || !reflect.DeepEqual(before, after) {
		return appliedNetwork{}, "draft_changed"
	}
	return appliedNetwork{Source: "confirmed_network", Complete: true, Generation: c.Generation, Revision: c.Revision, DraftRevision: strconv.FormatInt(before.Revision, 10), Ports: ports, Observed: c.Observed, Comparison: portable.CompareNetwork(*c, before), Document: doc}, ""
}

func (a *api) networkProjection(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Header.Set("X-Router-Passive", "1")
	if !a.authorizeAdministrator(w, r) {
		return
	}
	serveNetworkProjection(w, r, a.db, readNetworkOwner)
}

func serveNetworkProjection(w http.ResponseWriter, r *http.Request, db *sql.DB, load func(context.Context) (*network.ConfirmedNetwork, error)) {
	diagnostic := r.URL.RawQuery == "diagnostic=1"
	if r.URL.RawQuery != "" && !diagnostic {
		writeJSON(w, 400, map[string]string{"error": "invalid_projection_query"})
		return
	}
	result, reason := collectNetwork(r.Context(), db, load)
	if reason != "" {
		if diagnostic {
			summary := map[string]any{"source": "diagnostic", "complete": false, "error": reason}
			if draft, err := desiredstate.Read(r.Context(), db); err == nil {
				summary["draft_revision"] = strconv.FormatInt(draft.Revision, 10)
			}
			writeJSON(w, 200, summary)
		} else {
			code := 409
			if reason == "network_busy" || reason == "network_source_unavailable" || reason == "draft_unavailable" {
				code = 503
			}
			writeJSON(w, code, map[string]string{"error": reason})
		}
		return
	}
	writeJSON(w, 200, result)
}
