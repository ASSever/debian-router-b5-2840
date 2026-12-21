package privilegedagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

const journalWindow = 150

type JournalQuery struct {
	Unit     string `json:"unit"`
	Priority int    `json:"priority"`
	Minutes  int    `json:"minutes"`
	Limit    int    `json:"limit"`
	Cursor   string `json:"cursor,omitempty"`
}
type JournalPage struct {
	Events  []DiagnosticEvent `json:"events"`
	Partial bool              `json:"partial"`
	Next    string            `json:"next,omitempty"`
}

func JournalUnits() []string {
	units := slices.Clone(diagnosticUnits)
	slices.Sort(units)
	return slices.Compact(units)
}

func (q JournalQuery) Valid() bool {
	if !slices.Contains(diagnosticUnits, q.Unit) || (q.Priority != 3 && q.Priority != 4 && q.Priority != 6) || (q.Minutes != 15 && q.Minutes != 60 && q.Minutes != 1440) || (q.Limit != 10 && q.Limit != 25 && q.Limit != 50) {
		return false
	}
	return q.Cursor == "" || (len(q.Cursor) == 32 && strings.Trim(q.Cursor, "0123456789abcdef") == "")
}

func readJournal(ctx context.Context, q JournalQuery) Response {
	if !q.Valid() {
		return Response{Error: "invalid_journal"}
	}
	output, err := journalOutput(ctx, []string{"--system", "--boot", "--quiet", "--no-pager", "--reverse", "--output=json",
		"--output-fields=_SYSTEMD_UNIT,_PID,UNIT,PRIORITY,MESSAGE",
		"--lines=" + strconv.Itoa(journalWindow+1), "--unit=" + q.Unit,
		"--priority=" + strconv.Itoa(q.Priority), "--since=-" + strconv.Itoa(q.Minutes) + "min"})
	if err != nil {
		return Response{Error: "journal_unavailable"}
	}
	return journalPage(q, output)
}

// Bind the cursor to a page boundary in the current sanitized window. A cursor
// never becomes a journalctl argument and cannot expand the window.
func journalPage(q JournalQuery, output []byte) Response {
	if !q.Valid() {
		return Response{Error: "invalid_journal"}
	}
	events, err := parseEvents(output, q.Priority, journalWindow, q.Unit)
	if err != nil {
		return Response{Error: "journal_unavailable"}
	}
	partial := bytes.Count(output, []byte{'\n'}) != len(events)
	cursor := q.Cursor
	q.Cursor = ""
	encoded, _ := json.Marshal(struct {
		Filter JournalQuery
		Rows   []DiagnosticEvent
	}{q, events})
	key := func(index int) string {
		digest := sha256.Sum256(append(encoded, byte(index)))
		return hex.EncodeToString(digest[:16])
	}
	start := 0
	if cursor != "" {
		for start = q.Limit; start < len(events) && cursor != key(start); start += q.Limit {
		}
		if start >= len(events) {
			return Response{Error: "journal_changed"}
		}
	}
	end := min(start+q.Limit, len(events))
	page := JournalPage{Events: events[start:end], Partial: partial}
	if end < len(events) {
		page.Next = key(end)
	}
	return Response{Journal: &page}
}
