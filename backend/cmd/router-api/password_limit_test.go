package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
)

func TestPasswordLimiterBudgets(t *testing.T) {
	now := time.Unix(1000, 0)
	source := passwordSource("192.0.2.1:101")
	if source != passwordSource("[::ffff:192.0.2.1]:102") ||
		passwordSource("[2001:db8::1]:101") != passwordSource("[2001:db8::2]:102") {
		t.Fatal("password limiter did not normalize peer addresses")
	}
	var local passwordLimiter
	for i := 0; i < sourceBurst; i++ {
		if !local.acquire(now, source, 1) {
			t.Fatalf("source burst rejected request %d", i)
		}
		local.release()
	}
	if local.acquire(now.Add(sourceRefill-time.Nanosecond), source, 1) ||
		!local.acquire(now.Add(sourceRefill), source, 1) {
		t.Fatal("source budget did not recover at its refill time")
	}
	local.release()

	var global passwordLimiter
	for i := 0; i < passwordBurst/2; i++ {
		peer := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		if !global.acquire(now, peer, 2) {
			t.Fatalf("global budget rejected operation %d", i)
		}
		global.release()
	}
	if global.acquire(now, source, 1) || !global.acquire(now.Add(passwordRefill), source, 1) {
		t.Fatal("unexpected global refill")
	}
	global.release()

	var bounded passwordLimiter
	bounded.sources = make(map[netip.Addr]sourceBudget)
	for i := 0; i < maxSources; i++ {
		peer := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})
		bounded.sources[peer] = sourceBudget{lastUsed: now}
	}
	if bounded.acquire(now, source, 1) || len(bounded.sources) != maxSources {
		t.Fatal("source map grew past its limit")
	}
	if !bounded.acquire(now.Add(sourceTTL), source, 1) || len(bounded.sources) != 1 {
		t.Fatal("expired source entries were not collected")
	}
	bounded.release()
}

func TestPasswordLimiterConcurrentSlots(t *testing.T) {
	var limiter passwordLimiter
	now := time.Unix(1000, 0)
	results := make(chan bool, 20)
	var requests sync.WaitGroup
	for range cap(results) {
		requests.Add(1)
		go func() {
			defer requests.Done()
			results <- limiter.acquire(now, netip.IPv4Unspecified(), 1)
		}()
	}
	requests.Wait()
	close(results)
	admitted := 0
	for allowed := range results {
		if allowed {
			admitted++
			limiter.release()
		}
	}
	if admitted != maxPasswordWork || !limiter.acquire(now, netip.IPv4Unspecified(), 1) {
		t.Fatalf("password work slots: admitted %d, want %d followed by a recovery", admitted, maxPasswordWork)
	}
	limiter.release()
}

func TestLoginThrottleDoesNotBlockHealth(t *testing.T) {
	db, password := newAdministratorDB(t)
	now := time.Unix(1000, 0)
	a := &api{db: db, now: func() time.Time { return now }}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/login", a.login)
	mux.HandleFunc("GET /healthz", health)
	login := func(secret string, index int) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "https://router.test/api/auth/login",
			strings.NewReader(fmt.Sprintf(`{"password":%q}`, secret)))
		request.RemoteAddr = "192.0.2.1:52200"
		request.Header.Set("Origin", "https://router.test")
		request.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", index))
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, request)
		return recorder
	}
	results := make(chan *httptest.ResponseRecorder, 12)
	for i := range cap(results) {
		go func() { results <- login("wrong fixture password", i) }()
	}
	probe := httptest.NewRecorder()
	mux.ServeHTTP(probe, httptest.NewRequest(http.MethodGet, "https://router.test/healthz", nil))
	if probe.Code != http.StatusOK {
		t.Errorf("health during password checks returned %d", probe.Code)
	}
	var blocked int
	for range cap(results) {
		response := <-results
		switch response.Code {
		case http.StatusUnauthorized:
		case http.StatusTooManyRequests:
			blocked++
			if response.Header().Get("Retry-After") != "10" ||
				strings.TrimSpace(response.Body.String()) != `{"error":"too_many_attempts"}` ||
				response.Header().Get("Set-Cookie") != "" {
				t.Error("inconsistent throttle response")
			}
		default:
			t.Errorf("unexpected login status %d", response.Code)
		}
	}
	now = now.Add(sourceRefill)
	if blocked == 0 || login(password, 1).Code != http.StatusOK {
		t.Fatalf("throttle was not exercised or valid login failed after refill (blocked=%d)", blocked)
	}
}

func TestPasswordChangeBetweenVerificationAndSession(t *testing.T) {
	db, old := newAdministratorDB(t)
	ctx := t.Context()
	a := &api{db: db, now: time.Now}
	type result struct {
		token string
		err   error
	}
	ready := make(chan error, 1)
	resume := make(chan struct{})
	done := make(chan result, 1)
	go func() {
		verified, err := admin.Verify(ctx, db, old)
		ready <- err
		if err != nil {
			return
		}
		<-resume
		token, _, err := a.createLoginSession(ctx, verified)
		done <- result{token, err}
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	const replacement = "replacement fixture password"
	err := admin.ChangePassword(ctx, db, old, replacement)
	close(resume)
	stale := <-done
	if err != nil {
		t.Fatal(err)
	}
	if stale.token != "" || !errors.Is(stale.err, admin.ErrInvalidCredentials) {
		t.Fatal("a stale verified password created a session")
	}
	var sessions int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM sessions").Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("stale login persisted sessions: count=%d, error=%v", sessions, err)
	}
	if token, change, err := a.authenticateLogin(ctx, replacement); err != nil || token == "" || change {
		t.Fatal("the current password did not create an authenticated session")
	}
}
