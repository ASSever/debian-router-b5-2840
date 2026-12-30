package portable

import (
	"bytes"
	"testing"
)

// Neither the test endpoint nor an imagined lease may be restored from an
// archive. The compatibility probe has no persisted configuration.
func TestIGDProbeNotPortable(t *testing.T) {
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
	for _, key := range []string{"igd_probe", "igd_leases", "igd_registry", "igd_grants", "upnp"} {
		invalid := bytes.Replace(raw, []byte("{"), []byte(`{"`+key+`":{"enabled":true},`), 1)
		if _, err := Decode(invalid); err == nil {
			t.Fatal(key)
		}
		if _, err := DecodeYAML(append(bytes.Clone(y), []byte("\n"+key+":\n  enabled: true\n")...)); err == nil {
			t.Fatal(key)
		}
	}
}
