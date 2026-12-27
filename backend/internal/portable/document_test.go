package portable

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
}

func TestPortableReferenceAndExamples(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/portable-fields.md")
	if err != nil || strings.ReplaceAll(string(raw), "\r\n", "\n") != Reference() {
		t.Fatal("regenerate field reference", err)
	}
	for _, name := range []string{"portable-v1", "collections-v1", "full-v1"} {
		body := fixture(t, name)
		doc, err := Decode(body)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := Encode(doc)
		if err != nil || !bytes.Equal(body, encoded) {
			t.Fatal(name, "canonical encoding", err)
		}
		round, err := Decode(encoded)
		if err != nil || !reflect.DeepEqual(round, doc) {
			t.Fatal("round trip", err)
		}
	}
	old := fixture(t, "desired-v1")
	before := bytes.Clone(old)
	p, err := FromDesired(old)
	if err != nil || len(p.Unmapped) != 0 {
		t.Fatal("legacy projection", err)
	}
	encoded, err := Encode(p.Document)
	if err != nil || !bytes.Equal(encoded, fixture(t, "portable-v1")) || !bytes.Equal(old, before) {
		t.Fatal("changed source or projection")
	}
}

func TestPortablePresenceAndOrder(t *testing.T) {
	empty, err := Decode([]byte(`{"format":"b5.configuration","schema":1,"sections":{}}`))
	if err != nil || !reflect.DeepEqual(empty, Empty()) {
		t.Fatal("omitted")
	}
	for _, test := range []string{
		`{"mode":"merge","items":[]}`,
		`{"mode":"merge","items":[],"delete":[],"destructive":false}`,
		`{"mode":"merge","items":[],"delete":["old"],"destructive":true}`,
		`{"mode":"replace","items":[],"destructive":true}`,
	} {
		doc, err := Decode([]byte(`{"format":"b5.configuration","schema":1,"sections":{"devices":` + test + "}}"))
		if err != nil || doc.Sections.Devices == nil || doc.Sections.Devices.Items == nil {
			t.Fatal("explicit empty", err)
		}
		got, _ := Encode(doc)
		round, err := Decode(got)
		if err != nil || !reflect.DeepEqual(round, doc) {
			t.Fatal("presence", err)
		}
	}
	doc, err := Decode(fixture(t, "collections-v1"))
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(doc.Sections.Devices.Items)
	got, err := Encode(doc)
	if err != nil || !bytes.Equal(baseline, got) || doc.Sections.Devices.Items[0].ID != "desktop" {
		t.Fatal("device set or input mutated")
	}
	slices.Reverse(doc.Sections.Rules.Items)
	got, err = Encode(doc)
	if err != nil || bytes.Equal(baseline, got) {
		t.Fatal("policy order lost")
	}
	d, err := Decode(fixture(t, "portable-v1"))
	if err != nil {
		t.Fatal(err)
	}
	l := d.Sections.LAN.DHCP
	if l.Enabled || l.Domain != nil || l.DNS != nil {
		t.Fatal("false or absent")
	}
	blank := ""
	l.Domain = &blank
	l.DNS = &[]string{}
	got, err = Encode(d)
	if err != nil {
		t.Fatal(err)
	}
	d, err = Decode(got)
	if err != nil || !reflect.DeepEqual(l, d.Sections.LAN.DHCP) {
		t.Fatal("empty versus absent")
	}
}

func TestPortableFailures(t *testing.T) {
	reject := func(raw string, code string) {
		t.Helper()
		_, err := Decode([]byte(raw))
		var detail *Issue
		if !errors.As(err, &detail) || detail.Code != code || strings.Contains(err.Error(), "private-marker") {
			t.Fatalf("expected %s, got %v", code, err)
		}
	}
	doc := func(s string) string { return `{"format":"b5.configuration","schema":1,"sections":{` + s + "}}" }
	reject(`{"format":"zip","schema":1,"sections":{}}`, "foreign_format")
	reject(`{"format":"b5.configuration","schema":2,"sections":{}}`, "unsupported_schema")
	reject(`{"format":"b5.configuration","schema":1,"schema":1,"sections":{}}`, "invalid_json_or_duplicate_key")
	reject(`{"format":"b5.configuration","schema":1.0,"sections":{}}`, "integer_required")
	reject(doc("")+"{}", "extra_document")
	reject(doc(`"private-marker":true`), "unknown_field")
	reject(doc(`"WAN":{}`), "unknown_field")
	reject(doc(`"lan":null`), "null_not_allowed")
	reject(doc(`"wan":{"port_ref":"uplink0","mode":"dhcp"}`), "invalid_role")
	reject(doc(`"wan":{"port_ref":"wan","mode":"pppoe","credentials_ref":"../../private-marker"}`), "invalid_secret_reference")
	reject(doc(`"proxy":{"subscription_ref":"\ud800"}`), "invalid_json_or_duplicate_key")
	reject(doc(`"devices":{"mode":"replace","items":[]}`), "explicit_intent_required")
	reject(doc(`"devices":{"mode":"merge","items":[],"delete":["a"]}`), "explicit_intent_required")
	reject(doc(`"devices":{"mode":"replace","items":[],"delete":["a"],"destructive":true}`), "invalid_removal")
	reject(doc(`"devices":{"mode":"merge","items":[],"delete":["a","a"],"destructive":true}`), "duplicate_id")
	reject(doc(`"devices":{"mode":"merge","items":null}`), "null_not_allowed")
	reject(doc(`"rules":{"mode":"merge"}`), "field_required")
	reject(doc(`"wan":{"mode":"dhcp","port_ref":"wan","delete":true}`), "unknown_field")
	reject(strings.Repeat(" ", Limit+1), "document_too_large")
	raw := string(fixture(t, "collections-v1"))
	for _, test := range []struct{ key, replacement, code string }{
		{`"desktop"`, `"9007199254740993"`, "duplicate_id"},
		{`"a-last"`, `"z-first"`, "duplicate_id"},
		{`"offline_after_minutes": 0`, `"offline_after_minutes": -1`, "invalid_device"},
		{`"first_port": 123`, `"first_port": 65536`, "port_out_of_range"},
		{`"enabled": false`, `"enabled": 0`, "boolean_required"},
		{`"enabled": false,`, ``, "field_required"},
		{`"comment": ""`, `"comment": null`, "null_not_allowed"},
		{`"offline_after_minutes": 0`, `"offline_after_minutes": "0"`, "integer_required"},
		{`"mode": "merge"`, `"mode":"merge","m\u006fde":"merge"`, "invalid_json_or_duplicate_key"},
	} {
		reject(strings.Replace(raw, test.key, test.replacement, 1), test.code)
	}
}

func TestPortableLegacyBoundary(t *testing.T) {
	for _, raw := range []string{
		`{"version":1,"wan":{"mode":"dhcp"}}`,
		`{"version":1,"wan":{"mode":"pppoe","credentials_ref":"pppoe-credentials"}}`,
		`{"version":1,"wan":{"mode":"unknown"}}`,
	} {
		p, err := FromDesired([]byte(raw))
		unknown := strings.Contains(raw, "unknown")
		if err != nil || (p.Document.Sections.WAN == nil) != unknown || (len(p.Unmapped) > 0) != unknown {
			t.Fatal("conversion", err)
		}
		if _, err := Encode(p.Document); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{`{"version":2,"wan":{"mode":"dhcp"}}`, `{"version":1,"wan":{"mode":"pppoe","credentials_ref":"private-marker"}}`, `{"version":1,"wan":{"mode":"dhcp"},"revision":0}`} {
		if _, err := FromDesired([]byte(raw)); err == nil || strings.Contains(err.Error(), "private-marker") {
			t.Fatal("unsafe legacy input")
		}
	}
	var shape map[string]any
	if json.Unmarshal(fixture(t, "desired-v1"), &shape) != nil {
		t.Fatal("fixture")
	}
	shape["lan"].(map[string]any)["settings"].(map[string]any)["bridge"] = map[string]any{"members": []string{"enp2s0"}, "stp": false}
	raw, _ := json.Marshal(shape)
	p, err := FromDesired(raw)
	if err != nil || p.Document.Sections.LAN != nil || p.Document.Sections.WAN == nil || len(p.Unmapped) != 1 {
		t.Fatal("bridge must require mapping", err)
	}
}
