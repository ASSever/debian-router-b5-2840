package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
)

type captureSlot struct {
	mu      sync.Mutex
	file    *os.File
	owner   [32]byte
	expires time.Time
	timer   *time.Timer
}

// Unlink before writing any packets. Only this process holds the descriptor,
// even across abrupt termination or a restart without explicit cleanup.
func (s *captureSlot) put(owner [32]byte, b []byte, ttl time.Duration) error {
	f, err := os.CreateTemp("", "capture-*")
	if err != nil {
		return err
	}
	if err = os.Remove(f.Name()); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file != nil {
		s.timer.Stop()
		s.file.Close()
	}
	s.owner, s.file, s.expires = owner, f, time.Now().Add(ttl)
	s.timer = time.AfterFunc(ttl, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.file == f {
			f.Close()
			s.file = nil
		}
	})
	return nil
}

func (s *captureSlot) take(owner [32]byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil || s.owner != owner || !time.Now().Before(s.expires) {
		return nil, errMeasurement
	}
	f := s.file
	s.file = nil
	s.timer.Stop()
	defer f.Close()
	return io.ReadAll(io.NewSectionReader(f, 0, maxCapture))
}

var latestCapture captureSlot

func labOwner(r *http.Request) [32]byte {
	cookie, _ := r.Cookie(sessionCookieName)
	return sha256.Sum256([]byte(cookie.Value))
}

func (a *api) captureFile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	b, err := latestCapture.take(labOwner(r))
	if err != nil || !validCapture(b) {
		writeJSON(w, 404, map[string]string{"error": "capture_unavailable"})
		return
	}
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", `attachment; filename="router-loopback.pcap"`)
	w.WriteHeader(200)
	_, _ = w.Write(b)
}

func askLab(ctx context.Context, q labQuery) (labResult, error) {
	body, _ := json.Marshal(q)
	req, err := http.NewRequestWithContext(ctx, "POST", "http://lab/", bytes.NewReader(body))
	if err != nil {
		return labResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 2048,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", labSocket)
		}}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return labResult{}, err
	}
	defer res.Body.Close()
	var out labResult
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&out) != nil {
		return labResult{}, errMeasurement
	}
	return out, nil
}

func (a *api) measurement(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "GET" {
		if !a.authorizeAdministrator(w, r) {
			return
		}
		f, err := os.Stat(labSocket)
		writeJSON(w, 200, map[string]bool{"enabled": err == nil && f.Mode()&os.ModeSocket != 0})
		return
	}
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	fail := func(status int, code string) { writeJSON(w, status, map[string]string{"error": code}) }
	var req struct {
		labQuery
		Confirm  bool   `json:"confirm"`
		Password string `json:"password"`
	}
	if r.URL.RawQuery != "" || decodeLimitedJSON(w, r, &req, 2048) != nil || !req.valid() || !req.Confirm {
		fail(400, "invalid_measurement")
		return
	}
	if req.Operation == "capture" {
		if !a.admitPasswordCheck(w, r, 1) {
			return
		}
		_, err := admin.Verify(r.Context(), a.db, req.Password)
		a.passwords.release()
		if err != nil {
			fail(403, "confirmation_failed")
			return
		}
		if !a.authorizeAdministrator(w, r) {
			return
		}
	}
	if status := diagnosticsGate.enter(time.Now()); status != 0 {
		w.Header().Set("Retry-After", "2")
		fail(status, "measurement_busy")
		return
	}
	defer diagnosticsGate.leave()
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	result, err := askLab(ctx, req.labQuery)
	if err != nil || ctx.Err() != nil {
		fail(503, "measurement_unavailable")
		return
	}
	if req.Operation == "capture" {
		if !validCapture(result.Data) || latestCapture.put(labOwner(r), result.Data, 30*time.Second) != nil {
			fail(503, "capture_unavailable")
			return
		}
		writeJSON(w, 200, labResult{Size: len(result.Data)})
		return
	}
	if result.BPS <= 0 {
		fail(503, "measurement_unavailable")
		return
	}
	writeJSON(w, 200, labResult{BPS: result.BPS})
}
