package main

import (
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

func (a *api) readProxySubscription(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeAdministrator(w, r) {
		return
	}
	report, err := proxy.ReadReport(proxyStateDirectory())
	if err != nil {
		proxyImportError(w, http.StatusInternalServerError, "subscription_storage_failed")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

type feedOptions struct {
	Action   string `json:"action"`
	Remember bool   `json:"remember"`
	Internal bool   `json:"internal"`
	Minutes  int    `json:"interval_minutes"`
}

func (a *api) importProxySubscription(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_rejected"})
		return
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if !a.proxyImportLock.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "subscription_import_in_progress"})
		return
	}
	defer a.proxyImportLock.Unlock()
	var request struct {
		feedOptions
		Source   string `json:"source"`
		SourceID string `json:"source_id"`
		Revision string `json:"revision"`
		Name     string `json:"name"`
		Remove   bool   `json:"remove"`
		ServerID int    `json:"server_id"`
	}
	if err := decodeLimitedJSON(w, r, &request, 2<<20); err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			proxyImportError(w, http.StatusRequestEntityTooLarge, "subscription_too_large")
		} else {
			proxyImportError(w, http.StatusBadRequest, "invalid_request")
		}
		return
	}
	if len(request.Source) > proxy.MaxSubscriptionBytes {
		proxyImportError(w, http.StatusRequestEntityTooLarge, "subscription_too_large")
		return
	}
	if request.Minutes < 0 || request.Minutes > 10080 || len(request.SourceID) > 64 || len(request.Revision) > 64 || len(request.Name) > 192 {
		proxyImportError(w, 400, "invalid_request")
		return
	}
	if request.Action != "" {
		if request.Remove || request.Source != "" || request.Name != "" || request.Internal || request.Remember || request.ServerID != 0 || request.Action == "refresh" && request.Minutes != 0 {
			proxyImportError(w, 400, "invalid_request")
			return
		}
		a.manageFeed(w, r, request.Action, request.SourceID, request.Revision, request.Minutes)
		return
	}
	if request.Minutes > 0 && !request.Remember || request.Remove && (request.Remember || request.Internal) {
		proxyImportError(w, 400, "invalid_request")
		return
	}
	if request.Remove {
		if request.Source != "" || request.SourceID == "" || request.ServerID < 0 {
			proxyImportError(w, 400, "invalid_subscription")
			return
		}
		editProxySource(w, r, request.Revision, request.SourceID, "", nil, request.ServerID, "", feedOptions{})
		return
	}
	if request.ServerID != 0 {
		proxyImportError(w, 400, "invalid_subscription")
		return
	}
	content := request.Source
	source := strings.TrimSpace(content)
	lowerSource := strings.ToLower(source)
	savedURL := ""
	if !strings.ContainsAny(source, "\r\n") && (strings.HasPrefix(lowerSource, "https://") || strings.HasPrefix(lowerSource, "http://")) {
		var err error
		content, err = proxy.FetchSource(r.Context(), source, request.Internal)
		if request.Remember {
			savedURL = source
		}
		if err != nil {
			writeProxySourceError(w, err)
			return
		}
	} else if request.Remember || request.Internal {
		proxyImportError(w, 400, "invalid_subscription_url")
		return
	}
	subscription, err := proxy.Parse(content)
	if err != nil {
		writeProxySourceError(w, err)
		return
	}
	report := subscription.Report
	log.Printf("proxy subscription parsed: imported=%d rejected=%d", report.Imported, report.Rejected)
	if report.Imported == 0 || (savedURL != "" && report.Rejected != 0) {
		writeJSON(w, http.StatusUnprocessableEntity, report)
		return
	}
	editProxySource(w, r, request.Revision, request.SourceID, request.Name, &subscription, 0, savedURL, request.feedOptions)
}

// Callers serialize catalog writes with profile application using proxyImportLock.
func editProxySource(w http.ResponseWriter, r *http.Request, revision, id, name string, in *proxy.Subscription, member int, savedURL string, options feedOptions) {
	dir := proxyStateDirectory()
	state, err := proxy.LoadCatalog(dir)
	if err != nil {
		proxyImportError(w, 500, "subscription_storage_failed")
		return
	}
	if state.Report.ID != revision {
		proxyImportError(w, 409, "subscription_changed")
		return
	}
	var active proxy.Profile
	if id != "" {
		active, err = activeProxyProfile(r.Context())
		if err != nil {
			proxyImportError(w, 503, "proxy_profile_unavailable")
			return
		}
	}
	var candidate proxy.Subscription
	if member != 0 {
		candidate, err = state.DeleteServer(id, member, active)
	} else {
		candidate, err = state.EditSource(id, name, in, active)
	}
	switch {
	case errors.Is(err, proxy.ErrServerInUse), errors.Is(err, proxy.ErrSubscriptionChanged):
		proxyImportError(w, 409, err.Error())
		return
	case err != nil:
		writeProxySourceError(w, err)
		return
	}
	if savedURL != "" {
		if id == "" {
			id = candidate.Report.Sources[len(candidate.Report.Sources)-1].ID
		}
		if err := candidate.Remember(id, savedURL, options.Internal, options.Minutes, time.Now()); err != nil {
			proxyImportError(w, 400, "invalid_subscription")
			return
		}
	}
	saveProxyCatalog(w, dir, candidate)
}

func saveProxyCatalog(w http.ResponseWriter, dir string, candidate proxy.Subscription) {
	if err := proxy.Save(dir, candidate); err != nil {
		proxyImportError(w, 500, "subscription_storage_failed")
		return
	}
	report, err := proxy.ReadReport(dir)
	if err != nil || report.ID != candidate.Report.ID {
		proxyImportError(w, 500, "subscription_storage_failed")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func writeProxySourceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, proxy.ErrInvalidURL):
		proxyImportError(w, http.StatusBadRequest, "invalid_subscription_url")
	case errors.Is(err, proxy.ErrFetchFailed):
		proxyImportError(w, http.StatusBadGateway, "subscription_fetch_failed")
	case errors.Is(err, proxy.ErrSubscriptionTooLarge):
		proxyImportError(w, http.StatusRequestEntityTooLarge, "subscription_too_large")
	default:
		proxyImportError(w, http.StatusBadRequest, "invalid_subscription")
	}
}

func proxyImportError(w http.ResponseWriter, status int, code string) {
	log.Printf("proxy subscription: %s", code)
	writeJSON(w, status, map[string]string{"error": code})
}

func proxyStateDirectory() string {
	if path := os.Getenv("STATE_DIRECTORY"); path != "" {
		return path
	}
	return "."
}
