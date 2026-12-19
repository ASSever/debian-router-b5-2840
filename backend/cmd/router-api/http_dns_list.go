package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/resolver"
)

var dnsDownloads = make(chan struct{}, 2)

// Download only on an explicit admin action. A digest supplied independently
// of the server binds the review to exact bytes. No URL is persisted.
func (a *api) previewDNSList(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var input struct {
		URL    string `json:"url"`
		SHA256 string `json:"sha256"`
	}
	reject := func() { writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_dns_list"}) }
	if decodeJSON(w, r, &input) != nil || len(input.URL) > 1024 || len(input.SHA256) != 64 {
		reject()
		return
	}
	u, err := url.Parse(input.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		reject()
		return
	}
	if _, err := hex.DecodeString(input.SHA256); err != nil {
		reject()
		return
	}
	select {
	case dnsDownloads <- struct{}{}:
		defer func() { <-dnsDownloads }()
	default:
		writeJSON(w, 429, map[string]string{"error": "dns_list_busy"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	raw, err := proxy.Fetch(ctx, input.URL)
	sum := sha256.Sum256([]byte(raw))
	if err != nil || hex.EncodeToString(sum[:]) != input.SHA256 {
		reject()
		return
	}
	names, ok := resolver.ParseList(raw)
	if !ok {
		reject()
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"names": names})
}
