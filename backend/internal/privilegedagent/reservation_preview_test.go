package privilegedagent

import (
	"strings"
	"testing"
)

func TestReservationPreviewProtocol(t *testing.T) {
	for _, body := range []string{
		`{"operation":"reservation-preview"}`,
		`{"operation":"reservation-preview","reservation_batch":{"items":[]},"reservation_change":{}}`,
		`{"operation":"reservation-list","reservation_batch":{"items":[]}}`,
		`{"operation":"reservation-preview","reservation_batch":{"mode":"replace","items":[]}}`,
	} {
		if _, err := decodeRequest(strings.NewReader(body + "\n")); err == nil {
			t.Fatal("mixed or invalid request")
		}
	}
	wire := `{"operation":"reservation-preview","reservation_batch":{"items":[]}` + strings.Repeat(" ", maxRequestBytes) + "}\n"
	if _, err := decodeRequest(strings.NewReader(wire)); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeRequest(strings.NewReader(strings.Repeat(" ", 256<<10) + wire)); err == nil {
		t.Fatal("oversize request")
	}
}
