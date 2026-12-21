package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

func activeProxyProfile(ctx context.Context) (proxy.Profile, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	response, err := privilegedagent.SendLAN(ctx, agentSocketPath(), privilegedagent.Request{Operation: "proxy-profile-status"})
	if err != nil || response.ProxyProfile == nil || response.Error != "" {
		return proxy.Profile{}, proxy.ErrProfileUnavailable
	}
	return *response.ProxyProfile, nil
}

func (a *api) scheduleFeeds(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.refreshDue(ctx)
		}
	}
}

func (a *api) refreshDue(ctx context.Context) {
	if !a.writes.TryRLock() {
		return
	}
	defer a.writes.RUnlock()
	release, err := stateBarrier(false)
	if err != nil {
		return
	}
	defer release()
	dir := proxyStateDirectory()
	if _, err := os.Lstat(filepath.Join(dir, restoreJournalName)); !errors.Is(err, os.ErrNotExist) || !a.proxyImportLock.TryLock() {
		return
	}
	defer a.proxyImportLock.Unlock()
	state, err := proxy.LoadCatalog(dir)
	if err != nil {
		return
	}
	now := a.now()
	if id := state.Due(now); id != "" {
		candidate, err := state.Refresh(ctx, id, now, activeProxyProfile)
		if ctx.Err() == nil && !errors.Is(err, proxy.ErrRefreshLimited) {
			if proxy.Save(dir, candidate) != nil {
				log.Print("proxy refresh: subscription_storage_failed")
			}
		}
	}
}

func (a *api) manageFeed(w http.ResponseWriter, r *http.Request, action, id, revision string, minutes int) {
	dir := proxyStateDirectory()
	state, err := proxy.LoadCatalog(dir)
	if err != nil {
		proxyImportError(w, 500, "subscription_storage_failed")
		return
	}
	if revision != state.Report.ID {
		proxyImportError(w, 409, "subscription_changed")
		return
	}
	if state.Feeds[id] == "" {
		proxyImportError(w, 400, "invalid_subscription")
		return
	}
	switch action {
	case "schedule":
		if err = state.Schedule(id, minutes, a.now()); err != nil {
			proxyImportError(w, 400, "invalid_subscription")
			return
		}
	case "refresh":
		state, err = state.Refresh(r.Context(), id, a.now(), activeProxyProfile)
		if errors.Is(err, proxy.ErrRefreshLimited) {
			proxyImportError(w, 429, "refresh_limited")
			return
		}
		if r.Context().Err() != nil {
			return
		}
		if err != nil {
			if proxy.Save(dir, state) != nil {
				proxyImportError(w, 500, "subscription_storage_failed")
				return
			}
			switch {
			case errors.Is(err, proxy.ErrServerInUse):
				proxyImportError(w, 409, "server_in_use")
			case errors.Is(err, proxy.ErrProfileUnavailable):
				proxyImportError(w, 503, "proxy_profile_unavailable")
			default:
				writeProxySourceError(w, err)
			}
			return
		}
	default:
		proxyImportError(w, 400, "invalid_request")
		return
	}
	saveProxyCatalog(w, dir, state)
}
