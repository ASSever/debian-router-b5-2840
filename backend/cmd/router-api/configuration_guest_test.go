package main

import (
	"bytes"
	"context"
	"encoding/json"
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

// Disposable KVM only. Use a separate test DB and the guest's service
// profiles. Never print a downloaded document or create a live session.
func TestConfigurationGuest(t *testing.T) {
	mode := os.Getenv("B5_CONFIGURATION_GUEST")
	if mode == "" {
		t.Skip("requires provisioned disposable KVM")
	}
	db, password := newAdministratorDB(t)
	if err := admin.ChangePassword(t.Context(), db, password, password+"-replacement"); err != nil {
		t.Fatal(err)
	}
	token, err := authsession.Create(t.Context(), db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	handler := newAPIWithRegistry(db, nil)
	download := func(query string) []byte {
		for attempt := 0; attempt < 5; attempt++ {
			r := httptest.NewRequest("GET", "https://router.test/api/config/export"+query, nil)
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
			r.Header.Set("X-Router-Export", "1")
			w := httptest.NewRecorder()
			if mode == "candidate" {
				// Use the previous agent's separate read operations before packaging.
				handler.owner.serveConfiguration(w, r, func(ctx context.Context) (configurationSources, error) {
					c, err := readNetworkOwner(ctx)
					if err != nil {
						return configurationSources{}, errSnapshotBusy
					}
					files, err := loadBackupConfigs(ctx)
					return configurationSources{network: *c, files: files}, err
				})
			} else if mode == "installed" {
				handler.ServeHTTP(w, r)
			} else {
				t.Fatal("invalid fixture mode")
			}
			if w.Code == 409 {
				t.Log("retry after conflicting read")
				time.Sleep(time.Second / 3)
				continue
			}
			if w.Code != 200 || w.Header().Get("Content-Disposition") == "" {
				t.Fatal("guest export refused", w.Code)
			}
			return w.Body.Bytes()
		}
		t.Fatal("configuration unavailable")
		return nil
	}
	first := download("")
	doc, err := portable.Decode(first)
	if err != nil || doc.Sections.Services == nil || len(doc.Sections.Services.Units) < 14 || doc.Sections.Network == nil || doc.Sections.Devices == nil || len(doc.Sections.Devices.Items) != 0 {
		t.Fatal("incomplete guest document", err)
	}
	var pair struct{ JSON, YAML string }
	if json.Unmarshal(download("?format=pair"), &pair) != nil || pair.JSON != string(first) || pair.YAML != string(download("?format=yaml")) {
		t.Fatal("inconsistent guest pair")
	}
	parsed, err := portable.DecodeYAML([]byte(pair.YAML))
	if err != nil {
		t.Fatal("guest YAML", err)
	}
	if round, err := portable.Encode(parsed); err != nil || !bytes.Equal(first, round) {
		t.Fatal("guest round trip")
	}
	if mode == "installed" {
		before := validationChanges(t, db)
		verifyGuestUpload(t, handler, token, "application/json", pair.JSON, true)
		verifyGuestUpload(t, handler, token, "application/yaml", pair.YAML, true)
		verifyGuestPreview(t, handler, token, pair.JSON, pair.YAML)
		verifyGuestUpload(t, handler, token, "application/yaml", strings.Replace(pair.YAML, "schema: 1", "schema: 2", 1), false)
		if before != validationChanges(t, db) {
			t.Fatal("guest upload wrote to SQLite")
		}
	}
	if !bytes.Equal(first, download("")) {
		t.Fatal("unstable guest document")
	}
	if _, err := db.Exec(`INSERT INTO settings (key,value) VALUES ('admin.session_policy','{"idle":10,"absolute":720}')`); err != nil {
		t.Fatal(err)
	}
	want := bytes.Replace(first, []byte(`"idle_minutes": 720`), []byte(`"idle_minutes": 10`), 1)
	if bytes.Equal(first, want) || !bytes.Equal(want, download("")) {
		t.Fatal("guest policy isolation")
	}
}
