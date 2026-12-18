package main

import (
	"context"
	"errors"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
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
	if request.Remove {
		if request.Source != "" || request.SourceID == "" || request.ServerID < 0 {
			proxyImportError(w, 400, "invalid_subscription")
			return
		}
		editProxySource(w, r, request.Revision, request.SourceID, "", nil, request.ServerID)
		return
	}
	if request.ServerID != 0 {
		proxyImportError(w, 400, "invalid_subscription")
		return
	}
	content := request.Source
	source := strings.TrimSpace(content)
	lowerSource := strings.ToLower(source)
	if !strings.ContainsAny(source, "\r\n") && (strings.HasPrefix(lowerSource, "https://") || strings.HasPrefix(lowerSource, "http://")) {
		var err error
		content, err = proxy.Fetch(r.Context(), source)
		if err != nil {
			writeProxySourceError(w, err)
			return
		}
	}
	subscription, err := proxy.Parse(content)
	if err != nil {
		writeProxySourceError(w, err)
		return
	}
	report := subscription.Report
	log.Printf("proxy subscription parsed: imported=%d rejected=%d", report.Imported, report.Rejected)
	if report.Imported == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, report)
		return
	}
	editProxySource(w, r, request.Revision, request.SourceID, request.Name, &subscription, 0)
}

// Callers serialize catalog writes with profile application using proxyImportLock.
func editProxySource(w http.ResponseWriter, r *http.Request, revision, id, name string, in *proxy.Subscription, member int) {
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
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "proxy-profile-status"})
		if err != nil || response.ProxyProfile == nil || response.Error != "" {
			proxyImportError(w, 503, "proxy_profile_unavailable")
			return
		}
		active = *response.ProxyProfile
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
