package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

func validationChanges(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT total_changes()").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestConfigurationValidation(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	db, password := newAdministratorDB(t)
	if err := admin.ChangePassword(t.Context(), db, password, password+"-replacement"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err := authsession.Create(t.Context(), db, now)
	if err != nil {
		t.Fatal(err)
	}
	a := newAPIWithRegistry(db, nil).owner
	a.now = func() time.Time { return now.Add(time.Minute) }
	src := exportFixture(t)
	calls := 0
	read := func(context.Context) (configurationSources, error) { calls++; return src, nil }
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	const kind = "application/json"
	const minimal = `{"format":"b5.configuration","schema":1,"sections":{}}`
	request := func(content, body string, status int, change ...func(*http.Request)) portable.Validation {
		t.Helper()
		r := httptest.NewRequest("POST", "https://router.test/api/config/validate", strings.NewReader(body))
		r.Header.Set("Origin", "https://router.test")
		r.Header.Set("Content-Type", content)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		for _, f := range change {
			f(r)
		}
		w := httptest.NewRecorder()
		a.serveValidation(w, r, read)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Disposition") != "" || w.Header().Get("X-Correlation-ID") != "" {
			t.Fatalf("got %d want %d", w.Code, status)
		}
		all := fmt.Sprint(w.Header()) + w.Body.String() + logs.String()
		for _, marker := range []string{"private-marker", "canary", "https://", token, password, "192.0.2."} {
			if strings.Contains(all, marker) {
				t.Fatal("unsafe validation response or log")
			}
		}
		var result portable.Validation
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Valid != (status == 200) {
			t.Fatal("bad result")
		}
		if status == 200 && (result.Issues == nil || len(result.Issues) != 0 || result.Truncated) {
			t.Fatal("unexpected success")
		}
		return result
	}
	before := validationChanges(t, db)
	request(kind, minimal, 401, func(r *http.Request) { r.Header.Del("Cookie") })
	request(kind, minimal, 403, func(r *http.Request) { r.Header.Add("Origin", "https://other.test") })
	request(kind, minimal, 403, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") })
	request(kind, minimal, 400, func(r *http.Request) { r.URL.RawQuery = "apply=true" })
	request("text/plain", minimal, 415)
	request("application/json;charset=iso-8859-1", minimal, 415)
	request("application/json", minimal, 415, func(r *http.Request) { r.Header.Add("Content-Type", "application/yaml") })
	request(kind, minimal, 415, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") })
	request("multipart/form-data; boundary=hello", minimal, 415)
	request(kind, "format: private-marker", 400)
	request("application/yaml", "a: 1\n---\nprivate-marker: 2", 400)
	request(kind, `{"private-marker": 1, "private-marker": 2}`, 400)
	max := minimal + strings.Repeat(" ", portable.Limit-len(minimal))
	request(kind, max+" ", 413)
	request(kind, max+" ", 413, func(r *http.Request) { r.ContentLength = -1 })
	if calls != 0 {
		t.Fatal("owner read before syntax or access check")
	}
	request(kind, max, 200)
	request(kind, max[:len(max)-1], 200)
	request("application/json; charset=utf-8", minimal, 200)
	request("application/yaml", "format: b5.configuration\nschema: 1\nsections: {}", 200)
	raw, err := os.ReadFile("../../internal/portable/testdata/validation/three.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := request("application/yaml", string(raw), 422)
	if len(r.Issues) != 3 || r.Truncated || r.Issues[2].Code != "address_in_use" {
		t.Fatal("independent failures")
	}
	r = request(kind, `{"format":"private-marker","schema":2,"sections":{"private-marker":"https://private-marker.example"}}`, 422)
	if len(r.Issues) != 3 || r.Issues[1].Code != "foreign_format" {
		t.Fatal("foreign format")
	}
	if validationChanges(t, db) != before {
		t.Fatal("validation touched database")
	}
	read = func(context.Context) (configurationSources, error) {
		return configurationSources{}, errors.New("canary")
	}
	request(kind, minimal, 503)
	read = func(context.Context) (configurationSources, error) { return configurationSources{}, errSnapshotBusy }
	request(kind, minimal, 409)
	read = func(context.Context) (configurationSources, error) {
		calls++
		out := src
		out.network.Revision = fmt.Sprint(calls)
		return out, nil
	}
	request(kind, minimal, 409)
	if validationChanges(t, db) != before {
		t.Fatal("failure touched database")
	}
	// Hold the first request at an owner, race an upload and a logout.
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan int, 1)
	read = func(context.Context) (configurationSources, error) {
		select {
		case <-entered:
		default:
			close(entered)
			<-release
		}
		return src, nil
	}
	go func() {
		r := httptest.NewRequest("POST", "https://router.test/api/config/validate", strings.NewReader(minimal))
		r.Header.Set("Content-Type", kind)
		r.Header.Set("Origin", "https://router.test")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		w := httptest.NewRecorder()
		a.serveValidation(w, r, read)
		done <- w.Code
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("read blocked")
	}
	request(kind, minimal, 409)
	err = authsession.Revoke(t.Context(), db, token)
	close(release)
	if code := <-done; err != nil || code != 401 {
		t.Fatal("validation outlived session", code)
	}
}

// Test the production mux with the guest agent and an isolated API DB.
func verifyGuestUpload(t *testing.T, handler http.Handler, token, media, body string, valid bool) {
	t.Helper()
	for range 5 {
		r := httptest.NewRequest("POST", "https://router.test/api/config/validate", strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		r.Header.Set("Origin", "https://router.test")
		r.Header.Set("Content-Type", media)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code == 409 {
			t.Log("retry after conflicting target read")
			time.Sleep(time.Second / 3)
			continue
		}
		var report portable.Validation
		if json.Unmarshal(w.Body.Bytes(), &report) != nil || report.Valid != valid || valid && w.Code != 200 || !valid && (w.Code != 422 || len(report.Issues) != 1 || report.Issues[0].Code != "unsupported_schema") {
			t.Fatal("wrong validation response", w.Code, len(report.Issues))
		}
		return
	}
	t.Fatal("guest validation busy")
}
