package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	networkinventory "github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func TestRouteAccessContract(t *testing.T) {
	const origin = "https://router.test"
	stateDir := t.TempDir()
	t.Setenv("STATE_DIRECTORY", stateDir)
	// A non-directory parent fails immediately instead of triggering agent startup retries.
	noAgent := filepath.Join(stateDir, "no-agent")
	if err := os.WriteFile(noAgent, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTER_AGENT_SOCKET", filepath.Join(noAgent, "agent.sock"))
	webDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(webDir, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"index.html", "assets/app.js"} {
		if err := os.WriteFile(filepath.Join(webDir, path), []byte("public UI fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, initial := newAdministratorDB(t)
	handler := withDashboard(newAPIWithNetworkReaders(db, webDir,
		func() ([]networkinventory.Interface, error) { return []networkinventory.Interface{}, nil },
		func(string) (networkinventory.DHCPStatus, error) { return networkinventory.DHCPStatus{}, nil },
	), db, nil, "")

	request := func(method, path, body string, cookie *http.Cookie, from string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		if from != "" {
			req.Header.Set("Origin", from)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	check := func(t *testing.T, res *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		if res.Code != status || (code != "" && strings.TrimSpace(res.Body.String()) != `{"error":"`+code+`"}`) {
			t.Errorf("HTTP %d, want %d %q (response body %d bytes)", res.Code, status, code, res.Body.Len())
		}
		if res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Error("response must be non-cacheable and omit CORS origin")
		}
	}
	login := func(password string) *http.Cookie {
		t.Helper()
		body, err := json.Marshal(map[string]string{"password": password})
		if err != nil {
			t.Fatal(err)
		}
		res := request("POST", "/api/auth/login", string(body), nil, origin)
		check(t, res, http.StatusOK, "")
		cookie := findSessionCookie(t, res.Result().Cookies())
		if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.SameSite != http.SameSiteStrictMode {
			t.Error("administrator cookie lost a security attribute")
		}
		return cookie
	}

	reads := []struct {
		path  string
		ready int
	}{
		{"/api/dashboard", 503},
		{"/api/dashboard/overview", 200},
		{"/api/diagnostics/report", 503},
		{"/api/config/desired", 200},
		{"/api/config/audit", 200},
		{"/api/config/audit/export", 200},
		{"/api/network/interfaces", 200},
		{"/api/network/dhcp?interface=enp1s0", 200},
		{"/api/network/transaction", 503},
		{"/api/network/wan/line", 503},
		{"/api/network/wan/profile", 503},
		{"/api/network/wan/status", 503},
		{"/api/network/lan", 503},
		{"/api/network/lan/dns", 503},
		{"/api/network/firewall", 503},
		{"/api/network/traffic", 503},
		{"/api/network/firewall/igd", 503},
		{"/api/network/firewall/rules", 503},
		{"/api/network/routing", 503},
		{"/api/network/lan/reservations", 503},
		{"/api/network/lan/leases", 503},
		{"/api/network/lan/neighbors", 503},
		{"/api/network/lan/devices", 200},
		{"/api/network/lan/device-detail", 400},
		{"/api/network/wan/pppoe", 503},
		{"/api/proxy/subscription", 200},
		{"/api/proxy/subscription/batch", 200},
		{"/api/proxy/profile", 503},
		{"/api/vpn/status", 503},
		{"/api/zapret/status", 503},
	}
	writes := []struct {
		method, path string
		ready        int
	}{
		{"POST", "/api/backup", 403},
		{"POST", "/api/auth/sessions", 400},
		{"POST", "/api/auth/archive-permit", 400},
		{"POST", "/api/backup/restore", 415},
		{"POST", "/api/backup/preview", 415},
		{"PUT", "/api/config/desired", 428},
		{"POST", "/api/config/desired/rollback", 428},
		{"POST", "/api/config/plan", 400},
		{"POST", "/api/network/wan/static", 400},
		{"POST", "/api/network/wan/dhcp/select", 403},
		{"POST", "/api/network/wan/dhcp/provider", 403},
		{"POST", "/api/network/wan/dhcp/renew", 403},
		{"POST", "/api/network/wan/dhcp/release", 403},
		{"POST", "/api/network/wan/static/confirm", 400},
		{"POST", "/api/network/wan/static/rollback", 400},
		{"POST", "/api/network/wan/diagnostic", 503},
		{"POST", "/api/network/wan/diagnostic?public_ipv4=0", 400},
		{"POST", "/api/network/wan/line", 400},
		{"POST", "/api/network/wan/line/confirm", 400},
		{"POST", "/api/network/wan/line/rollback", 400},
		{"POST", "/api/network/firewall", 503},
		{"POST", "/api/network/firewall/zones", 400},
		{"POST", "/api/network/firewall/igd", 400},
		{"PUT", "/api/network/firewall/rules", 400},
		{"PUT", "/api/network/routing", 400},
		{"POST", "/api/network/firewall/confirm", 400},
		{"POST", "/api/network/firewall/rollback", 400},
		{"PUT", "/api/network/lan/dns", 400},
		{"POST", "/api/network/lan/dns/clear-cache", 503},
		{"POST", "/api/network/lan/reservations", 400},
		{"PATCH", "/api/network/lan/reservations", 400},
		{"PATCH", "/api/network/lan/devices", 400},
		{"DELETE", "/api/network/lan/reservations", 400},
		{"POST", "/api/network/lan", 400},
		{"POST", "/api/network/lan/preview", 400},
		{"POST", "/api/network/lan/confirm", 400},
		{"POST", "/api/network/lan/rollback", 400},
		{"POST", "/api/network/wan/pppoe", 400},
		{"POST", "/api/network/wan/pppoe/confirm", 400},
		{"POST", "/api/network/wan/pppoe/rollback", 400},
		{"POST", "/api/network/wan/pppoe/reconnect", 400},
		{"POST", "/api/network/wan/pppoe/disconnect", 403},
		{"POST", "/api/proxy/subscription", 400},
		{"POST", "/api/proxy/subscription/check", 400},
		{"POST", "/api/proxy/subscription/batch", 400},
		{"PUT", "/api/proxy/profile", 400},
		{"POST", "/api/network/path/simulate", 400},
		{"POST", "/api/network/path/reserve", 400},
		{"PUT", "/api/network/path/reserve", 400},
		{"POST", "/api/network/path/editor", 400},
		{"PUT", "/api/network/path/editor", 400},
		{"POST", "/api/vpn/check", 400},
		{"POST", "/api/vpn/prepare", 400},
		{"POST", "/api/vpn/apply", 400},
		{"POST", "/api/vpn/cancel", 400},
		{"POST", "/api/vpn/probe", 400},
		{"POST", "/api/vpn/configure", 400},
		{"POST", "/api/vpn/add", 400},
		{"POST", "/api/vpn/revoke", 400},
		{"POST", "/api/vpn/confirm", 400},
		{"POST", "/api/vpn/export", 400},
		{"POST", "/api/vpn/qr", 400},
		{"POST", "/api/zapret/enable", 400},
		{"POST", "/api/zapret/disable", 400},
		{"POST", "/api/zapret/profile", 400},
		{"POST", "/api/zapret/exceptions", 400},
	}
	probeSession := func(name string, cookie *http.Cookie, denial int, reason string, passwordChangeRequired bool) {
		t.Run(name, func(t *testing.T) {
			for _, route := range reads {
				for _, method := range []string{"GET", "HEAD"} {
					t.Run(method+" "+route.path, func(t *testing.T) {
						status := route.ready
						if denial != 0 {
							status = denial
						}
						check(t, request(method, route.path, "", cookie, ""), status, reason)
					})
				}
			}
			for _, route := range writes {
				t.Run(route.method+" "+route.path, func(t *testing.T) {
					status := route.ready
					if denial != 0 {
						status = denial
					}
					check(t, request(route.method, route.path, "{", cookie, origin), status, reason)
					if denial == 0 {
						check(t, request(route.method, route.path, "{", cookie, "https://elsewhere.test"), 403, "origin_rejected")
					}
				})
			}
			health := request("GET", "/healthz", "", cookie, "")
			check(t, health, 200, "")
			if strings.TrimSpace(health.Body.String()) != `{"status":"ok"}` {
				t.Error("public health returned more than its minimal status")
			}
			for _, path := range []string{"/healthz", "/", "/assets/app.js"} {
				for _, method := range []string{"GET", "HEAD"} {
					check(t, request(method, path, "", cookie, ""), 200, "")
				}
			}
			check(t, request("POST", "/api/auth/login", "{", cookie, origin), 400, "invalid_request")
			check(t, request("POST", "/api/auth/login", "{", cookie, ""), 403, "origin_rejected")
			for _, method := range []string{"GET", "HEAD"} {
				session := request(method, "/api/auth/session", "", cookie, "")
				if denial == 401 {
					check(t, session, 401, "unauthorized")
				} else {
					check(t, session, 200, "")
					var body map[string]bool
					if err := json.Unmarshal(session.Body.Bytes(), &body); err != nil || !body["authenticated"] || body["must_change_password"] != passwordChangeRequired {
						t.Error("session status did not describe the administrator's password state")
					}
				}
			}
			if denial == 401 {
				check(t, request("PUT", "/api/auth/password", "{", cookie, origin), 401, "unauthorized")
			} else {
				check(t, request("PUT", "/api/auth/password", "{", cookie, origin), 400, "invalid_request")
			}
			check(t, request("PUT", "/api/auth/password", "{", cookie, ""), 403, "origin_rejected")
			check(t, request("DELETE", "/api/auth/session", "", cookie, ""), 403, "origin_rejected")
			check(t, request("DELETE", "/api/auth/session", "", cookie, origin), 204, "")
		})
	}

	probeSession("without cookie", nil, 401, "unauthorized", false)
	probeSession("initial password", login(initial), 403, "password_change_required", true)
	first := login(initial)
	replacement := initial + "-replacement"
	change, err := json.Marshal(map[string]string{"current_password": initial, "new_password": replacement})
	if err != nil {
		t.Fatal(err)
	}
	check(t, request("PUT", "/api/auth/password", string(change), first, origin), 204, "")
	probeSession("revoked by password change", first, 401, "unauthorized", false)
	probeSession("after password change", login(replacement), 0, "", false)
	expired, err := authsession.Create(t.Context(), db, time.Now().Add(-2*authsession.Lifetime))
	if err != nil {
		t.Fatal(err)
	}
	probeSession("expired session", &http.Cookie{Name: sessionCookieName, Value: expired}, 401, "unauthorized", false)
	check(t, request("OPTIONS", "/api/network/interfaces", "", nil, "https://elsewhere.test"), 405, "")
}
