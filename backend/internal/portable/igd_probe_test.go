package portable

import (
	"bytes"
	"strings"
	"testing"
)

// Neither the test endpoint nor an imagined lease may be restored from an
// archive. The compatibility probe has no persisted configuration.
func TestIGDBeforeControl(t *testing.T) {
	raw := fixture(t, "full-v1")
	doc, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	y, err := EncodeYAML(doc)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := DecodeYAML(y)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := Encode(restored)
	if err != nil || !bytes.Equal(raw, enc) {
		t.Fatal("previous archive changed")
	}
	for _, key := range []string{
		"diagnostics.network.igdCommand.action",
		"diagnostics.network.igdCommand.id",
		"diagnostics.network.igdCommand.source",
		"diagnostics.network.igdSnapshot.disabled",
		"diagnostics.network.igdSnapshot.grants",
		"diagnostics.network.igdSnapshot.now",
		"diagnostics.network.igdSnapshot.state",
	} {
		if bytes.Contains(y, []byte(key)) || bytes.Contains(enc, []byte(key)) || bytes.Contains(enc, []byte("igd_runtime")) {
			t.Fatal(key)
		}
	}
}

func TestIGDWithControl(t *testing.T) {
	raw := fixture(t, "full-v1")
	doc, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	y, err := EncodeYAML(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"diagnostics.network.igdCommand.action",
		"diagnostics.network.igdCommand.id",
		"diagnostics.network.igdCommand.source",
		"diagnostics.network.igdSnapshot.disabled",
		"diagnostics.network.igdSnapshot.grants",
		"diagnostics.network.igdSnapshot.now",
		"diagnostics.network.igdSnapshot.state",
	} {
		field := key[strings.LastIndexByte(key, '.')+1:]
		invalid := bytes.Replace(raw, []byte("{"), []byte(`{"igd_runtime":{"`+field+`":"local"},`), 1)
		if _, err := Decode(invalid); err == nil {
			t.Fatal(key)
		}
		if _, err := DecodeYAML(append(bytes.Clone(y), []byte("\nigd_runtime:\n  "+field+": local\n")...)); err == nil {
			t.Fatal(key)
		}
	}
	for _, key := range []string{"igd_probe", "igd_leases", "igd_registry", "igd_grants", "igd_runtime", "igd_conntrack", "upnp"} {
		invalid := bytes.Replace(raw, []byte("{"), []byte(`{"`+key+`":{"enabled":true},`), 1)
		if _, err := Decode(invalid); err == nil {
			t.Fatal(key)
		}
		if _, err := DecodeYAML(append(bytes.Clone(y), []byte("\n"+key+":\n  enabled: true\n")...)); err == nil {
			t.Fatal(key)
		}
	}
}
