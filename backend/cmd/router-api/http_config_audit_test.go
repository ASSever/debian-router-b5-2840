package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
)

func TestConfigurationAuditRollbackAndRedaction(t *testing.T) {
	db, _ := newAdministratorDB(t)
	if _, err := db.Exec("UPDATE settings SET value='0' WHERE key='admin.must_change'"); err != nil {
		t.Fatal(err)
	}
	token, err := authsession.Create(t.Context(), db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	oldOutput := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(oldOutput) })
	const origin = "https://router.test"
	const marker = "PRIVATE-SECRET-AUDIT-FIXTURE"
	api := newAPI(db)
	request := func(method, path, tag, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		req.Header.Set("Origin", origin)
		if tag != "" {
			req.Header.Set("If-Match", tag)
		}
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		if response.Code != status {
			t.Fatalf("%s %s: got %d want %d", method, path, response.Code, status)
		}
		return response
	}
	const desired = "/api/config/desired"
	const dhcp = `{"version":1,"wan":{"mode":"dhcp"}}`
	request("PUT", desired+"?dry_run=1", `"0"`, dhcp, 200)
	request("PUT", desired, `"0"`, `{"version":1,"wan":{"mode":"pppoe","password":"`+marker+`"}}`, 400)
	saved := request("PUT", desired, `"0"`, dhcp, 200)
	request("PUT", desired, `"0"`, dhcp, 412)
	request("POST", desired+"/rollback", `"0"`, `{"revision":0}`, 412)
	rolled := request("POST", desired+"/rollback", `"1"`, `{"revision":0}`, 200)
	if rolled.Header().Get("ETag") != `"2"` || !strings.Contains(rolled.Body.String(), `"mode":"unknown"`) {
		t.Fatal("rollback did not restore the validated draft as a new revision")
	}
	if _, err := db.Exec(`UPDATE desired_revisions SET digest=X'00' WHERE revision=1`); err != nil {
		t.Fatal(err)
	}
	request("POST", desired+"/rollback", `"2"`, `{"revision":1}`, 409)
	if read := request("GET", desired, "", "", 200); read.Header().Get("ETag") != `"2"` {
		t.Fatal("corrupt historical content changed the current revision")
	}
	export := request("GET", "/api/config/audit/export", "", "", 200)
	var result struct{ Events []database.AuditEvent }
	if err := json.Unmarshal(export.Body.Bytes(), &result); err != nil || len(result.Events) != 6 {
		t.Fatalf("invalid audit or dry run recorded: count=%d, %v", len(result.Events), err)
	}
	for _, event := range result.Events {
		if event.Time.Location() != time.UTC || event.Session == "" || !strings.Contains(logs.String(), event.Correlation) {
			t.Fatal("missing UTC, session identifier or matching system log correlation")
		}
	}
	if event := result.Events[4]; event.Correlation != saved.Header().Get("X-Correlation-ID") ||
		event.Result != "success" || event.Before == nil || *event.Before != 0 || event.After == nil || *event.After != 1 {
		t.Fatalf("invalid successful revision audit: %+v", event)
	}
	for _, secret := range []string{token, marker, `"mode"`, `"password"`} {
		if strings.Contains(export.Body.String(), secret) || strings.Contains(logs.String(), secret) {
			t.Fatal("metadata export or system log included a secret or payload")
		}
	}
	if _, err := db.Exec(`CREATE TRIGGER reject_audit BEFORE INSERT ON config_audit BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	request("PUT", desired, `"2"`, dhcp, 503)
	if read := request("GET", desired, "", "", 200); read.Header().Get("ETag") != `"2"` {
		t.Fatal("draft advanced without its audit event")
	}
}
