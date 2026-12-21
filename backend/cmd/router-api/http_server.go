package main

import (
	"crypto/tls"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	httpHeaderTimeout = 5 * time.Second
	httpReadTimeout   = 15 * time.Second
	httpWriteTimeout  = 60 * time.Second
	httpIdleTimeout   = 60 * time.Second
	httpHeaderLimit   = 16 << 10
)

func newHTTPServer(address string, handler http.Handler) *http.Server {
	bounded := http.MaxBytesHandler(handler, maxRestoreBytes)
	return &http.Server{
		Addr: address,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" {
				if _, err := os.Stat("/run/debian-router-upgrading"); !os.IsNotExist(err) {
					w.Header().Set("Retry-After", "5")
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "upgrade_in_progress"})
					return
				}
			}
			if (r.URL.Path == restoreRoute || r.URL.Path == previewRoute) && strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data;") {
				const limit = maxSealedBytes + 8192
				if r.ContentLength > limit {
					writeJSON(w, 413, map[string]string{"error": "request_too_large"})
					return
				}
				http.MaxBytesHandler(handler, limit).ServeHTTP(w, r)
				return
			}
			if r.ContentLength > maxRestoreBytes {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request_too_large"})
				return
			}
			bounded.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: httpHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
		MaxHeaderBytes:    httpHeaderLimit,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
}
