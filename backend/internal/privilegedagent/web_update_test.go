package privilegedagent

import (
	"strings"
	"testing"
)

func TestUpdateBoundary(t *testing.T) {
	revision := strings.Repeat("a", 32)
	for _, input := range []UpdateChange{{"check", revision}, {"install", revision}} {
		if !input.Valid() {
			t.Fatal("valid request rejected")
		}
	}
	for _, input := range []UpdateChange{{"check", ""}, {"install", "../"}, {"install", revision + "0"}, {"install; reboot", revision}, {"https://example.invalid", revision}} {
		if input.Valid() {
			t.Fatal("invalid request accepted")
		}
	}
	for _, r := range []Request{{Operation: "update-request"}, {Operation: "update-status", Interface: "test"}, {Operation: "update-request", Interface: "test", Update: &UpdateChange{"check", revision}}} {
		if updateRequest(r).Error != "invalid_update" {
			t.Fatal("mixed request accepted")
		}
	}
}
