package privilegedagent

import (
	"strings"
	"testing"
)

func TestReservationCommitProtocol(t *testing.T) {
	id := strings.Repeat("a", 48)
	valid := `{"operation":"reservation-commit","reservation_commit":{"id":"` + id + `","revision":"` + strings.Repeat("a", 64) + `","batch":{"expected_zone":"lan0","items":[]}}}`
	result := `{"operation":"reservation-result","reservation_id":"` + id + `"}`
	for _, s := range []string{valid, result} {
		if _, err := decodeRequest(strings.NewReader(s + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{strings.Replace(valid, "items", "Items", 1), strings.Replace(valid, "[]", "null", 1),
		strings.Replace(valid, `"items"`, `"items":[],"items"`, 1), strings.Replace(valid, "lan0", "", 1),
		strings.Replace(valid, `"items"`, `"target":{"address":"192.0.2.1/24"},"items"`, 1),
		strings.Replace(valid, `"operation"`, `"reservation_batch":null,"operation"`, 1),
		strings.Replace(valid, `"operation"`, `"reservation_change":{},"operation"`, 1),
		strings.Replace(valid, "reservation-commit", "reservation-list", 1),
		strings.Replace(result, id, "../file", 1), strings.Replace(result, "reservation-result", "reservation-change", 1),
		strings.Repeat(" ", 256<<10) + valid} {
		if _, err := decodeRequest(strings.NewReader(s + "\n")); err == nil {
			t.Fatal("invalid batch accepted")
		}
	}
}
