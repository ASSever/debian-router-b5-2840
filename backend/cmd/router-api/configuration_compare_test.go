package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/configplan"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

func verifyGuestPreview(t *testing.T, handler http.Handler, token, body, yaml string) {
	t.Helper()
	var first []byte
	var tag string
	for _, stage := range []struct{ media, data string }{{"json", body}, {"yaml", yaml}} {
		for attempt := 0; ; attempt++ {
			r := httptest.NewRequest("POST", "https://router.test/api/config/compare", strings.NewReader(stage.data))
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
			r.Header.Set("Content-Type", "application/"+stage.media)
			r.Header.Set("Origin", "https://router.test")
			if tag != "" {
				r.Header.Set("If-Match", tag)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code == 409 && attempt < 4 {
				t.Log("retry after conflicting comparison read")
				time.Sleep(time.Second / 3)
				continue
			}
			var preview configplan.FilePreview
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &preview) != nil || len(preview.Rows) != 0 || preview.Receipt == "" || w.Header().Get("ETag") != "\""+preview.Receipt+"\"" {
				t.Fatal("guest self-comparison", w.Code)
			}
			if tag != "" && !bytes.Equal(first, w.Body.Bytes()) {
				t.Fatal("different guest preview")
			}
			first, tag = w.Body.Bytes(), w.Header().Get("ETag")
			break
		}
	}
}

func TestConfigurationComparison(t *testing.T) {
	ctx := t.Context()
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	db, password := newAdministratorDB(t)
	if err := admin.ChangePassword(ctx, db, password, password+"-replacement"); err != nil {
		t.Fatal(err)
	}
	a := newAPIWithRegistry(db, nil).owner
	now := time.Now()
	a.now = func() time.Time { return now }
	token, err := authsession.Create(ctx, db, now)
	if err != nil {
		t.Fatal(err)
	}
	other, err := authsession.Create(ctx, db, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO device_profiles(zone,mac,name,revision) VALUES('lan','02:00:00:00:00:12','Demo',1)`); err != nil {
		t.Fatal(err)
	}
	src := exportFixture(t)
	file := filepath.Join(t.TempDir(), "system.json")
	for _, f := range src.files {
		if f.Name == "reference/system.json" {
			if err := os.WriteFile(file, f.Data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	read := func(context.Context) (configurationSources, error) {
		data, err := os.ReadFile(file)
		out := src
		out.files = append(src.files[:0:0], src.files...)
		for i, f := range out.files {
			if f.Name == "reference/system.json" {
				out.files[i].Data = data
			}
		}
		return out, err
	}
	before := validationChanges(t, db)
	base, err := collectConfiguration(ctx, db, read)
	if err != nil {
		t.Fatal(err)
	}
	doc := base.document
	encode := func() string {
		b, err := portable.Encode(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const kind = "application/json"
	request := func(who, media, body, tag string, code int, alter ...func(*http.Request)) configplan.FilePreview {
		t.Helper()
		r := httptest.NewRequest("POST", "https://router.test/api/config/compare", strings.NewReader(body))
		r.Header.Set("Content-Type", media)
		r.Header.Set("Origin", "https://router.test")
		if who != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: who})
		}
		if tag != "" {
			r.Header.Set("If-Match", tag)
		}
		for _, f := range alter {
			f(r)
		}
		w := httptest.NewRecorder()
		a.serveInspection(w, r, read, true)
		if w.Code != code || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status %d want %d", w.Code, code)
		}
		for _, s := range []string{"canary", password, token, other, "age1", "https://", "enp1s0"} {
			if strings.Contains(w.Body.String()+w.Header().Get("ETag"), s) {
				t.Fatal("private source in response")
			}
		}
		var result configplan.FilePreview
		if code == 200 {
			if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Receipt == "" || result.Mode != "preview" || w.Header().Get("ETag") != `"`+result.Receipt+`"` {
				t.Fatal("invalid receipt")
			}
		} else if code == 412 {
			var failed struct {
				Error   string
				Preview configplan.FilePreview
			}
			if json.Unmarshal(w.Body.Bytes(), &failed) != nil || failed.Error != "preview_stale" || failed.Preview.Receipt == "" || `"`+failed.Preview.Receipt+`"` == tag {
				t.Fatal("missing replacement")
			}
			result = failed.Preview
		} else if w.Header().Get("ETag") != "" || bytes.Contains(w.Body.Bytes(), []byte("receipt")) {
			t.Fatal("partial preview on error")
		}
		return result
	}
	original := encode()
	request("", kind, original, "", 401)
	request(token, kind, original, "", 403, func(r *http.Request) { r.Header.Del("Origin") })
	request(token, kind, original, "", 400, func(r *http.Request) { r.URL.RawQuery = "apply=true" })
	request(token, "application/zip", original, "", 415)
	request(token, kind, strings.Repeat(" ", portable.Limit+1), "", 413)
	request(token, kind, "{", "", 400)
	request(token, kind, `{"format":"b5.configuration","schema":2,"sections":{}}`, "", 422)
	for _, bad := range []string{"*", `"7"`, `W/"a"`, `"a","b"`} {
		request(token, kind, original, bad, 400)
	}
	view := request(token, kind, original, "", 200)
	tag := `"` + view.Receipt + `"`
	if len(view.Rows) != 0 || view.Rows == nil {
		t.Fatal("false differences")
	}
	data, err := portable.EncodeYAML(doc)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	request(token, "application/yaml", string(data), tag, 200)
	request(token, kind, original, tag, 400, func(r *http.Request) { r.Header.Add("If-Match", tag) })
	request(other, kind, original, tag, 412)
	request(token, kind, `{"schema":1,"sections":{},"format":"b5.configuration"}`, tag, 412)
	// Rewrite a genuine file independently, without altering public values.
	raw, err := os.ReadFile(file)
	if err != nil || os.WriteFile(file, append(raw, '\n'), 0600) != nil {
		t.Fatal("fixture rewrite")
	}
	replacement := request(token, kind, original, tag, 412)
	if len(replacement.Rows) != 0 {
		t.Fatal("representation changed public values")
	}
	tag = `"` + replacement.Receipt + `"`
	src.network.Revision = "9"
	request(token, kind, original, tag, 412)
	doc.Sections.Services.System.Hostname = "b5-lab"
	body := encode()
	tab1 := request(token, kind, body, "", 200)
	if len(tab1.Rows) != 1 || tab1.Rows[0].Path != "sections.services.system.hostname" {
		t.Fatal("wrong preview")
	}
	if before != validationChanges(t, db) {
		t.Fatal("comparison changed sqlite")
	}
	tag = `"` + tab1.Receipt + `"`
	// Same authenticated session, second tab and the existing profile owner.
	key := devices.Key{Zone: "lan", MAC: "02:00:00:00:00:12"}
	for i, name := range []string{"From another tab", "Demo"} {
		if _, err := a.devices.Save(ctx, key, devices.Settings{Name: name, OfflineAfterMinutes: 15}, uint64(i+1)); err != nil {
			t.Fatal(err)
		}
		before = validationChanges(t, db)
		next := request(token, kind, body, tag, 412)
		if len(next.Rows) != 2-i || before != validationChanges(t, db) {
			t.Fatal("bad replacement preview")
		}
	}
	if err := authsession.Revoke(ctx, db, token); err != nil {
		t.Fatal(err)
	}
	request(token, kind, body, tag, 401)
}
