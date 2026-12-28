package portable

import (
	"os"
	"strings"
	"testing"
)

func TestReservationImport(t *testing.T) {
	for _, format := range []string{"json", "yaml"} {
		raw, err := os.ReadFile("testdata/paired-v1." + format)
		if err != nil {
			t.Fatal(err)
		}
		b, err := ExtractReservations(raw, format)
		if err != nil || b.Items == nil || len(b.Items) != 0 || b.Mode != "merge" {
			t.Fatal(format, err)
		}
	}
	b, err := ExtractReservations([]byte("items:\n  - mac: \"bad\"\n  - address: \"192.0.2.2\"\n"), "yaml")
	if err != nil || len(b.Items) != 2 || b.Items[0].MAC != "bad" || b.Items[1].Address != "192.0.2.2" {
		t.Fatal("row order", err)
	}
	for _, body := range []string{`{"items":[],"items":[]}`, `{"items":[],"target":{"address":"192.0.2.1/24"}}`, `{"items":[],"mode":"replace"}`, `{"items":[{"secret":"not-returned"}]}`, `{"items":null}`, `{"items":[]}{}`, strings.Repeat("x", Limit+1)} {
		if _, err := ExtractReservations([]byte(body), "json"); err == nil {
			t.Fatal("invalid import accepted")
		}
	}
	for _, y := range []string{"items: &r []\ndelete: *r", "items: []\n---\nitems: []", "items: []\nitems: []"} {
		if _, err := ExtractReservations([]byte(y), "yaml"); err == nil {
			t.Fatal("unsafe YAML accepted")
		}
	}
}
