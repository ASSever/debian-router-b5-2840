package main

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
)

func (a *api) verifyAgain(w http.ResponseWriter, r *http.Request, password string) bool {
	if !a.admitPasswordCheck(w, r, 1) {
		return false
	}
	_, err := admin.Verify(r.Context(), a.db, password)
	a.passwords.release()
	if err != nil {
		writeJSON(w, 403, map[string]string{"error": "reauth_failed"})
		return false
	}
	return a.authorizeAdministrator(w, r)
}

func (a *api) sessions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeAdministrator(w, r) {
		return
	}
	reject := func(status int, code string) { writeJSON(w, status, map[string]string{"error": code}) }
	if r.URL.RawQuery != "" {
		reject(400, "invalid_session_request")
		return
	}
	var change *authsession.Change
	if r.Method == "POST" {
		if !sameOrigin(r) {
			reject(403, "origin_rejected")
			return
		}
		var input struct {
			authsession.Change
			Password string `json:"password"`
			Confirm  bool   `json:"confirm"`
		}
		if decodeLimitedJSON(w, r, &input, 2048) != nil || !input.Confirm || !input.Valid() {
			reject(400, "invalid_session_request")
			return
		}
		// Valid restricts the audit label to the four supported operations.
		if audit, ok := r.Context().Value(configAuditKey{}).(*auditedResponse); ok {
			audit.sessionAction = input.Action
		}
		if !a.verifyAgain(w, r, input.Password) {
			return
		}
		change = &input.Change
	}
	cookie, _ := r.Cookie(sessionCookieName)
	view, err := authsession.Manage(r.Context(), a.db, cookie.Value, a.now(), change)
	if errors.Is(err, authsession.ErrConflict) {
		reject(409, "sessions_changed")
		return
	}
	if err != nil {
		reject(503, "sessions_unavailable")
		return
	}
	if change != nil && change.Action == "all" {
		clearSessionCookie(w)
		w.WriteHeader(204)
		return
	}
	writeJSON(w, 200, view)
}

// A ZIP upload cannot carry the administrator password in its body. A
// separate same-origin request grants one short, session-bound use.
type archivePermits struct {
	mu     sync.Mutex
	active map[[32]byte]time.Time
}

const permitCookie = "__Host-router_archive"

func (a *api) archivePermit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var input struct{ Action, Password string }
	if r.URL.RawQuery != "" || decodeLimitedJSON(w, r, &input, 2048) != nil || (input.Action != "backup" && input.Action != "restore") {
		writeJSON(w, 400, map[string]string{"error": "invalid_action"})
		return
	}
	if !a.verifyAgain(w, r, input.Password) {
		return
	}
	cookie, _ := r.Cookie(sessionCookieName)
	nonce := rand.Text()
	key := permitKey(cookie.Value, input.Action, nonce)
	p := &a.archives
	p.mu.Lock()
	if p.active == nil {
		p.active = make(map[[32]byte]time.Time)
	}
	now := a.now()
	for k, end := range p.active {
		if !end.After(now) {
			delete(p.active, k)
		}
	}
	if len(p.active) >= 64 {
		p.mu.Unlock()
		writeJSON(w, 429, map[string]string{"error": "too_many_requests"})
		return
	}
	p.active[key] = now.Add(time.Minute)
	p.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: permitCookie, Value: nonce, Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteStrictMode, MaxAge: 60})
	w.WriteHeader(http.StatusNoContent)
}

func permitKey(token, action, nonce string) [32]byte {
	return sha256.Sum256([]byte(token + "\x00" + action + "\x00" + nonce))
}

func (a *api) consumeArchivePermit(w http.ResponseWriter, r *http.Request, action string) bool {
	user, _ := r.Cookie(sessionCookieName)
	nonce, err := r.Cookie(permitCookie)
	if err == nil && user != nil {
		key := permitKey(user.Value, action, nonce.Value)
		p := &a.archives
		p.mu.Lock()
		until := p.active[key]
		delete(p.active, key)
		p.mu.Unlock()
		if until.After(a.now()) {
			return true
		}
	}
	writeJSON(w, 403, map[string]string{"error": "reauth_required"})
	return false
}
