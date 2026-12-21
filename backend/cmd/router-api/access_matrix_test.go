package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// Exercise the production mux with an isolated state directory and no live agent.
// The table is checked against route registration by tests/test_access_matrix.py.
func TestAccessMatrix(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	t.Setenv("ROUTER_AGENT_SOCKET", t.TempDir()+"/unused.sock")
	db, password := newAdministratorDB(t)
	handler := withDashboard(newAPI(db), db, nil, "test")
	routes, err := os.ReadFile("testdata/access.tsv")
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://router.test"
	send := func(method, path, source, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if source != "" {
			r.Header.Set("Origin", source)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	login := send("POST", "/api/auth/login", origin, `{"password":"`+password+`"}`, nil)
	if login.Code != 200 {
		t.Fatal("synthetic login failed")
	}
	cookie := findSessionCookie(t, login.Result().Cookies())
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("session cookie flags")
	}
	for _, row := range strings.Split(strings.TrimSpace(string(routes)), "\n") {
		fields := strings.Fields(row)
		if len(fields) != 3 {
			t.Fatal("invalid access row")
		}
		method, path, role := fields[0], fields[1], fields[2]
		t.Run(method+path, func(t *testing.T) {
			if method != "GET" {
				for _, other := range []string{"", "https://other.test"} {
					if got := send(method, path, other, "{}", cookie).Code; got != http.StatusForbidden {
						t.Errorf("foreign or absent origin: got %d", got)
					}
				}
			}
			w := send(method, path, origin, "{}", nil)
			if w.Header().Get("Content-Security-Policy") == "" {
				t.Error("missing CSP")
			}
			want := http.StatusUnauthorized
			switch role {
			case "login":
				want = http.StatusUnauthorized
			case "logout":
				want = http.StatusNoContent
			case "public":
				want = http.StatusOK
			case "session":
			case "admin":
				if got := send(method, path, origin, "{}", cookie).Code; got != http.StatusForbidden {
					t.Errorf("password rotation required: got %d", got)
				}
			default:
				t.Fatal("unknown role")
			}
			if w.Code != want {
				t.Errorf("anonymous: got %d, want %d", w.Code, want)
			}
		})
	}
}
