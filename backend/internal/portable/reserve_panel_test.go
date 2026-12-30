package portable

import (
	"bytes"
	"strings"
	"testing"
)

func TestBeforeReservePanel(t *testing.T) {
	raw := fixture(t, "full-v1")
	d, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	y, err := EncodeYAML(d)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := DecodeYAML(y)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Encode(restored)
	for _, key := range []string{
		"diagnostics.network.ReserveSettings.down",
		"diagnostics.network.ReserveSettings.first",
		"diagnostics.network.ReserveSettings.pause",
		"diagnostics.network.ReserveSettings.return",
		"diagnostics.network.ReserveSettings.up",
		"diagnostics.network.ReserveRequest.action",
		"diagnostics.network.ReserveRequest.confirm",
		"diagnostics.network.ReserveRequest.expires",
		"diagnostics.network.ReserveRequest.member",
		"diagnostics.network.ReserveRequest.receipt",
		"diagnostics.network.ReserveRequest.revision",
		"diagnostics.network.ReserveRequest.seconds",
		"diagnostics.network.ReserveRequest.settings",
	} {
		if err != nil || !bytes.Equal(raw, out) || bytes.Contains(y, []byte("reserve_panel")) || bytes.Contains(out, []byte(key)) {
			t.Fatal(key)
		}
	}
}

func TestWithReservePanel(t *testing.T) {
	raw := fixture(t, "full-v1")
	d, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	y, err := EncodeYAML(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"diagnostics.network.ReserveSettings.down",
		"diagnostics.network.ReserveSettings.first",
		"diagnostics.network.ReserveSettings.pause",
		"diagnostics.network.ReserveSettings.return",
		"diagnostics.network.ReserveSettings.up",
		"diagnostics.network.ReserveRequest.action",
		"diagnostics.network.ReserveRequest.confirm",
		"diagnostics.network.ReserveRequest.expires",
		"diagnostics.network.ReserveRequest.member",
		"diagnostics.network.ReserveRequest.receipt",
		"diagnostics.network.ReserveRequest.revision",
		"diagnostics.network.ReserveRequest.seconds",
		"diagnostics.network.ReserveRequest.settings",
	} {
		field := key[strings.LastIndexByte(key, '.')+1:]
		invalid := bytes.Replace(raw, []byte("{"), []byte(`{"reserve_panel":{"`+field+`":"local"},`), 1)
		if _, err := Decode(invalid); err == nil {
			t.Fatal(key)
		}
		if _, err := DecodeYAML(append(bytes.Clone(y), []byte("\nreserve_panel:\n  "+field+": local\n")...)); err == nil {
			t.Fatal(key)
		}
	}
}
