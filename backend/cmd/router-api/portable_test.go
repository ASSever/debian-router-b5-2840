package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

func TestDesiredHTTPRevisionContractProjection(t *testing.T) {
	db, first := newAdministratorDB(t)
	if err := admin.ChangePassword(t.Context(), db, first, rand.Text()); err != nil {
		t.Fatal(err)
	}
	token, err := authsession.Create(t.Context(), db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	handler := newAPI(db)
	read := func(query string, code int) []byte {
		req := httptest.NewRequest("GET", "https://router.test/api/config/draft-projection"+query, nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		if out.Code != code || out.Header().Get("Cache-Control") != "no-store" || out.Header().Get("ETag") != "" {
			t.Fatal("read", out.Code)
		}
		return out.Body.Bytes()
	}
	read("?apply=true", 400)
	empty := read("", 200)
	if !bytes.Contains(empty, []byte(`"present":false`)) || !bytes.Contains(empty, []byte(`"sections":{}`)) {
		t.Fatal("invented draft")
	}
	const doc = `{"version":1,"wan":{"mode":"dhcp"}}`
	req := httptest.NewRequest("PUT", "https://router.test/api/config/desired", strings.NewReader(doc))
	req.Header.Set("If-Match", `"0"`)
	req.Header.Set("Origin", "https://router.test")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, req)
	if out.Code != 200 {
		t.Fatal("legacy API")
	}
	var countBefore, countAfter int
	if db.QueryRow("select total_changes()").Scan(&countBefore) != nil {
		t.Fatal("changes")
	}
	var result struct {
		Present  bool   `json:"present"`
		Revision string `json:"draft_revision"`
		portable.Projection
	}
	raw := read("", 200)
	if !bytes.Equal(raw, read("", 200)) || json.Unmarshal(raw, &result) != nil || !result.Present || result.Revision != "1" || result.Document.Sections.WAN.Mode != "dhcp" {
		t.Fatal("inconsistent read")
	}
	saved, err := desiredstate.Read(t.Context(), db)
	if err != nil || saved.Revision != 1 || db.QueryRow("select total_changes()").Scan(&countAfter) != nil || countBefore != countAfter {
		t.Fatal("writes on read")
	}
	var projection, canonical bytes.Buffer
	if portableCommand([]string{"from-desired"}, strings.NewReader(doc), &projection) != nil || !bytes.Contains(projection.Bytes(), []byte(`"port_ref":"wan"`)) {
		t.Fatal("conversion")
	}
	data, _ := json.Marshal(result.Document)
	if portableCommand([]string{"check"}, bytes.NewReader(data), &canonical) != nil {
		t.Fatal("CLI")
	}
	if _, err := portable.Decode(canonical.Bytes()); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"check"}, {"from-desired"}, {"apply"}, {"check", "unexpected"}} {
		var output bytes.Buffer
		if portableCommand(args, strings.NewReader(`{"private-marker":"unsafe"}`), &output) == nil || output.Len() != 0 {
			t.Fatal("accepted invalid command")
		}
	}
}
