package main

import (
	"bytes"
	"encoding/json"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"testing"
)

func TestSelectivePreviewDoesNotImportCredentials(t *testing.T) {
	profiles, e := devices.ReadProfiles(`[{"zone":"lan","mac":"02:00:00:00:00:01","name":"example","comment":"sensitive","offline_after_minutes":30}]`)
	if e != nil {
		t.Fatal(e)
	}
	f := restoreArchive{profiles: profiles, settings: map[string]string{"admin.password_hash": "sensitive"}, configs: []agent.BackupConfig{{Name: "etc/debian-router-b5-2840/mqtt.json", Data: []byte("sensitive")}}}
	in := restoreInputs{}
	diffs := previewChanges(in, f)
	data, _ := json.Marshal(diffs)
	if bytes.Contains(data, []byte("sensitive")) || bytes.Contains(data, []byte("example")) {
		t.Fatal("preview exposed values")
	}
	for _, bad := range []string{"", "network", "monitor", "devices,devices", "devices,password", "devices,network", "../"} {
		if _, ok := selectComponents(bad, in, f, diffs); ok {
			t.Fatal("unsupported selection")
		}
	}
	r, ok := selectComponents("devices", in, f, diffs)
	if !ok || len(r.configs) != 0 || len(r.settings) != 0 || len(r.profiles) != 1 {
		t.Fatal("selection escaped scope")
	}
	db, _ := newAdministratorDB(t)
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := devices.MergeProfiles(t.Context(), tx, r.profiles); err != nil {
		t.Fatal(err)
	}
	var name string
	if err := tx.QueryRow("SELECT name FROM device_profiles WHERE zone='lan'").Scan(&name); err != nil || name != "example" {
		t.Fatal("profile readback")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM device_profiles").Scan(&count); err != nil || count != 0 {
		t.Fatal("profile rollback")
	}
}
