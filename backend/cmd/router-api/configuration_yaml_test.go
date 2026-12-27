package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

func TestConfigurationFormatSelection(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	db, password := newAdministratorDB(t)
	if err := admin.ChangePassword(t.Context(), db, password, password+"-replacement"); err != nil {
		t.Fatal(err)
	}
	token, err := authsession.Create(t.Context(), db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a := newAPIWithRegistry(db, nil).owner
	source := exportFixture(t)
	calls := 0
	get := func(format, who string, code int) []byte {
		t.Helper()
		r := httptest.NewRequest("GET", "https://router.test/api/config/export?format="+format, nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: who})
		r.Header.Set("X-Router-Export", "1")
		w := httptest.NewRecorder()
		a.serveConfiguration(w, r, func(context.Context) (configurationSources, error) { calls++; return source, nil })
		h := w.Header()
		if w.Code != code || h.Get("Cache-Control") != "no-store" || bytes.Contains(w.Body.Bytes(), []byte("canary")) || strings.Contains(h.Get("Content-Disposition"), "canary") {
			t.Fatal("boundary", w.Code)
		}
		if code != 200 && h.Get("Content-Disposition") != "" {
			t.Fatal("partial download")
		}
		if code == 200 && format == "yaml" && (h.Get("Content-Disposition") != `attachment; filename="router-configuration.yaml"` || h.Get("Content-Type") != "application/yaml") {
			t.Fatal("wrong media type")
		}
		return w.Body.Bytes()
	}
	get("yaml", "", 401)
	get("pair", "", 401)
	get("yml", token, 400)
	get("json&format=yaml", token, 400)
	exportSlot <- struct{}{}
	get("pair", token, 409)
	<-exportSlot
	if calls != 0 {
		t.Fatal("early read")
	}
	var pair struct{ JSON, YAML string }
	if json.Unmarshal(get("pair", token, 200), &pair) != nil || calls != 2 {
		t.Fatal("expected one capture")
	}
	if string(get("json", token, 200)) != pair.JSON || string(get("yaml", token, 200)) != pair.YAML {
		t.Fatal("inconsistent format selection")
	}
	doc, err := portable.DecodeYAML([]byte(pair.YAML))
	if err != nil {
		t.Fatal(err)
	}
	data, err := portable.Encode(doc)
	if err != nil || string(data) != pair.JSON {
		t.Fatal("mixed document")
	}
}
