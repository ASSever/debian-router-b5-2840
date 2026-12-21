package privilegedagent

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestJournalPages(t *testing.T) {
	q := JournalQuery{Unit: "debian-router-api.service", Priority: 4, Minutes: 60, Limit: 10}
	var b bytes.Buffer
	for i := range 160 {
		_ = json.NewEncoder(&b).Encode(map[string]any{"__REALTIME_TIMESTAMP": "1735689600123456", "_SYSTEMD_UNIT": q.Unit, "PRIORITY": "4", "MESSAGE": "certificate failed fake-private-data <script>", "other": i})
	}
	out := journalPage(q, b.Bytes())
	if !out.Journal.Partial || len(out.Journal.Events) != 10 || out.Journal.Next == "" {
		t.Fatal("missing limit")
	}
	data, _ := json.Marshal(out)
	if bytes.Contains(data, []byte("fake-private")) || !bytes.Contains(data, []byte("tls_failure")) {
		t.Fatal("unsafe output")
	}
	q.Cursor = out.Journal.Next
	if !q.Valid() || journalPage(q, b.Bytes()).Journal == nil {
		t.Fatal("valid continuation rejected")
	}
	q.Priority = 3
	if journalPage(q, b.Bytes()).Error != "journal_changed" {
		t.Fatal("cross-filter cursor accepted")
	}
	q.Priority = 4
	count := 10
	for q.Cursor != "" && count <= 150 {
		page := journalPage(q, b.Bytes()).Journal
		count += len(page.Events)
		q.Cursor = page.Next
	}
	if count != 150 || q.Cursor != "" {
		t.Fatal("page bound")
	}
	for _, bad := range []JournalQuery{
		{"--system", 4, 15, 10, ""}, {q.Unit, 7, 60, 10, ""}, {q.Unit, 4, -1, 10, ""}, {q.Unit, 4, 60, 151, ""}, {q.Unit, 4, 60, 10, strings.Repeat("x", 32)},
	} {
		if bad.Valid() || journalPage(bad, b.Bytes()).Error != "invalid_journal" {
			t.Fatal("query accepted")
		}
	}
}
