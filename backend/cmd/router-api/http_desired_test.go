package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
)

func TestDesiredHTTPRevisionContract(t *testing.T) {
	db, _ := newAdministratorDB(t)
	if _, err := db.Exec("UPDATE settings SET value='0' WHERE key='admin.must_change'"); err != nil {
		t.Fatal(err)
	}
	if required, err := admin.MustChange(t.Context(), db); err != nil || required {
		t.Fatalf("administrator must be initialized: %t %v", required, err)
	}
	token, err := authsession.Create(t.Context(), db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://router.test"
	const document = `{"version":1,"wan":{"mode":"dhcp"}}`
	api := newAPI(db)
	for _, step := range []struct {
		method, query, tag, body string
		status                   int
		resultTag, contains      string
	}{
		{"GET", "", "", "", 200, `"0"`, `"mode":"unknown"`},
		{"PUT", "", "", document, 428, "", "revision_required"},
		{"PUT", "", "*", document, 400, "", "invalid_revision"},
		{"PUT", "", `"0"`, `{"version":9,"wan":{"mode":"dhcp"}}`, 422, "", "unsupported_config_version"},
		{"PUT", "", `"0"`, `{"version":1,"wan":{"mode":"pppoe","password":"fixture"}}`, 400, "", "invalid_desired_config"},
		{"PUT", "?dry_run=1", `"0"`, document, 200, "", `"mode":"dhcp"`},
		{"GET", "", "", "", 200, `"0"`, `"mode":"unknown"`},
		{"PUT", "", `"0"`, document, 200, `"1"`, `"mode":"dhcp"`},
		{"PUT", "", `"0"`, `{"version":1,"wan":{"mode":"unknown"}}`, 412, "", "revision_conflict"},
		{"GET", "", "", "", 200, `"1"`, `"mode":"dhcp"`},
		{"PUT", "", `"1"`, `{"version":1,"wan":{"mode":"unknown"}}`, 200, `"2"`, `"mode":"unknown"`},
	} {
		req := httptest.NewRequest(step.method, origin+"/api/config/desired"+step.query, strings.NewReader(step.body))
		req.Header.Set("Origin", origin)
		if step.tag != "" {
			req.Header.Set("If-Match", step.tag)
		}
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		if response.Code != step.status || response.Header().Get("ETag") != step.resultTag ||
			!strings.Contains(response.Body.String(), step.contains) {
			t.Fatalf("%s %s If-Match=%q: HTTP %d ETag=%q body=%s", step.method, step.query, step.tag,
				response.Code, response.Header().Get("ETag"), response.Body)
		}
	}
}
