package portable

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func inspectIssues(t *testing.T, raw []byte, format string, target Document, codes ...string) Validation {
	t.Helper()
	before := bytes.Clone(raw)
	doc, r := Inspect(raw, format).ValidateAgainst(target)
	if r.Valid != (len(codes) == 0) || len(r.Issues) != len(codes) || r.Truncated || !bytes.Equal(before, raw) {
		t.Fatalf("want %v, got %+v", codes, r)
	}
	if !r.Valid && doc.Format != "" {
		t.Fatal("partial candidate returned")
	}
	for i, e := range r.Issues {
		if e.Code != codes[i] || e.Line < 1 || e.Column < 1 || e.Fix == "" || e.FixEN == "" || e.Path == "" {
			t.Fatalf("unexpected issue %+v", e)
		}
	}
	b, _ := json.Marshal(r)
	for _, key := range []string{"private-marker", "unexpected", "unknown_example", "192.0.2.", "https://"} {
		if bytes.Contains(b, []byte(key)) {
			t.Fatal("untrusted text in report")
		}
	}
	return r
}

func TestInspectionCoordinates(t *testing.T) {
	for name, code := range map[string]string{"unknown": "unknown_field", "type": "string_required", "occupied": "address_in_use"} {
		inspectIssues(t, fixture(t, "validation/"+name), "json", Empty(), code)
	}
	raw, err := os.ReadFile("testdata/validation/three.yaml")
	if err != nil {
		t.Fatal(err)
	}
	report := inspectIssues(t, raw, "yaml", Empty(), "unknown_field", "boolean_required", "address_in_use")
	for i, want := range []struct {
		path      string
		line, col int
	}{
		{"sections", 4, 3},
		{"sections.lan.dhcp.enabled", 15, 16},
		{"sections.network.reservations.items[0].address", 23, 20},
	} {
		got := report.Issues[i]
		if got.Line != want.line || got.Column != want.col || got.Path != want.path {
			t.Fatal("wrong original position", got)
		}
	}
	raw = []byte("{\n  \"format\":\"private-marker\", \"schema\":false,\n  \"sections\":{\"ошибка\":1,\"wan\":{\"mode\":\"dhcp\",\"port_ref\":\"management\"}}}")
	result := inspectIssues(t, raw, "json", Empty(), "integer_required", "unknown_field", "foreign_format", "invalid_role")
	if result.Issues[1].Line != 3 || result.Issues[1].Column != 15 || result.Issues[3].Column != 58 {
		t.Fatal("Unicode position", result.Issues)
	}
}

func TestInspectionAgreement(t *testing.T) {
	for _, name := range []string{"portable-v1", "collections-v1", "paired-v1", "full-v1"} {
		raw := fixture(t, name)
		target, err := Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		y, err := EncodeYAML(target)
		if err != nil {
			t.Fatal(err)
		}
		for format, data := range map[string][]byte{"json": raw, "yaml": y} {
			doc, r := Inspect(data, format).ValidateAgainst(target)
			if !r.Valid || r.Truncated || r.Issues == nil || len(r.Issues) > 0 || !reflect.DeepEqual(doc, target) {
				t.Fatalf("%s %s: %+v", name, format, r)
			}
		}
	}
}

func TestInspectionLimits(t *testing.T) {
	for _, count := range []int{IssueLimit - 1, IssueLimit, IssueLimit + 1} {
		keys := []string{}
		for i := range count {
			keys = append(keys, fmt.Sprintf(`"private-marker-%d":{}`, i))
		}
		raw := []byte(`{"format":"b5.configuration","schema":1,"sections":{` + strings.Join(keys, ",") + `}}`)
		for _, format := range []string{"json", "yaml"} {
			doc, report := Inspect(raw, format).ValidateAgainst(Empty())
			if report.Valid || doc.Format != "" || len(report.Issues) != min(count, IssueLimit) || report.Truncated != (count > IssueLimit) {
				t.Fatal(count, report)
			}
		}
	}
	for _, raw := range []string{`{}{}`, `{"schema":1,"schema":1}`, "[\xff]", strings.Repeat("[", 17) + strings.Repeat("]", 17)} {
		if _, fail := Inspect([]byte(raw), "json").SyntaxFailure(); !fail {
			t.Fatal("syntax accepted")
		}
	}
	inspectIssues(t, []byte("format: null\nschema: 1.5\nsections: false\n"), "yaml", Empty(), "null_not_allowed", "unsupported_yaml_scalar", "object_required")
	inspectIssues(t, []byte(`{"format":"b5.configuration","schema":9007199254740992,"sections":{}}`), "json", Empty(), "integer_out_of_range")
	inspectIssues(t, []byte(`{"format":"b5.configuration","schema":1,"sections":{"wan":{},"lan":null}}`), "json", Empty(), "field_required", "field_required", "null_not_allowed")
}

func TestInspectionTarget(t *testing.T) {
	target, err := Decode(fixture(t, "full-v1"))
	if err != nil {
		t.Fatal(err)
	}
	check := func(s string, codes ...string) {
		t.Helper()
		inspectIssues(t, []byte(`{"format":"b5.configuration","schema":1,"sections":{`+s+`}}`), "json", target, codes...)
	}
	check(`"wan":{"port_ref":"wan","mode":"pppoe","credentials_ref":"pppoe-credentials"}`, "missing_secret")
	check(`"proxy":{"subscription_ref":"https://private-marker.example/"}`, "invalid_secret_reference")
	check(`"wan":{"port_ref":"wan","mode":"static","static":{"address":"192.0.2.2/24","gateway":"192.0.2.1","dns":["203.0.113.1"]}}`, "overlapping_networks")
	target.Sections.Network.Reservations.Items = []Reservation{{"old", "02:00:00:00:00:aa", "192.0.2.70"}}
	data := bytes.Replace(fixture(t, "validation/occupied"), []byte(`"192.0.2.1"`), []byte(`"192.0.2.70"`), 1)
	inspectIssues(t, data, "json", target, "address_in_use")
	inspectIssues(t, bytes.Replace(data, []byte(`"new"`), []byte(`"old"`), 1), "json", target)
}

func TestInspectionSourceOrder(t *testing.T) {
	doc, err := Decode(fixture(t, "paired-v1"))
	if err != nil {
		t.Fatal(err)
	}
	original, err := Decode(fixture(t, "paired-v1"))
	if err != nil {
		t.Fatal(err)
	}
	rows := doc.Sections.Devices.Items
	slices.Reverse(rows)
	rows[0].Name = strings.Repeat("я", 65)
	rows[0].Offline = -1
	rows[1].ID = rows[0].ID
	rows[1].MAC = rows[0].MAC
	doc.Sections.Services.Panel.Idle = 721
	doc.Sections.Services.Schedule.Keep = 0
	raw, _ := json.MarshalIndent(doc, "", "  ")
	r := inspectIssues(t, raw, "json", original, "duplicate_id", "invalid_name", "invalid_timeout", "duplicate_device", "invalid_settings", "invalid_settings")
	if r.Issues[1].Path != "sections.devices.items[0].name" || r.Issues[0].Path != "sections.devices.items[1].id" {
		t.Fatal("sorted index")
	}
}

func TestInspectionConcurrentFieldErrors(t *testing.T) {
	target, err := Decode(fixture(t, "full-v1"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Decode(fixture(t, "full-v1"))
	if err != nil {
		t.Fatal(err)
	}
	n := doc.Sections.Network
	n.Line = &Line{Priority: 9}
	n.PPP = &PPPSizes{MTU: 1900}
	n.DNS.Primary = "private-marker"
	s := doc.Sections.Services
	s.Schedule.Keep = 0
	s.Schedule.Hours = 900
	s.Schedule.MiB = -1
	s.System.Hostname = "-"
	raw, _ := json.Marshal(doc)
	r := inspectIssues(t, raw, "json", target, "invalid_line", "invalid_pppoe", "invalid_dns", "invalid_settings", "invalid_settings", "invalid_settings", "invalid_settings")
	for i, path := range []string{"system.hostname", "schedule.hours", "schedule.keep", "schedule.mib"} {
		if r.Issues[i+3].Path != "sections.services."+path {
			t.Fatal("profile coordinate")
		}
	}
}

func TestInspectionMissingCapabilities(t *testing.T) {
	raw := fixture(t, "full-v1")
	target, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	s := target.Sections.Services
	s.VPN.Client = nil
	s.Units[0].Mode = "missing"
	s.Transport.Servers = nil
	s.Schedule.Recipient = ""
	inspectIssues(t, raw, "json", target, "unsupported_service", "missing_secret", "missing_secret", "unknown_server")
}
