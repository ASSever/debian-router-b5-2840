package portable

import (
	"bytes"
	"strings"
	"testing"
)

func TestBeforeFlowReserve(t *testing.T) {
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
		"diagnostics.network.flowPlan.backup",
		"diagnostics.network.flowPlan.capacity",
		"diagnostics.network.flowPlan.health",
		"diagnostics.network.flowPlan.lifetime_seconds",
	} {
		if err != nil || !bytes.Equal(raw, out) || bytes.Contains(y, []byte("flow_reserve")) || bytes.Contains(out, []byte(key)) {
			t.Fatal(key)
		}
	}
}

func TestWithFlowReserve(t *testing.T) {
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
		"diagnostics.network.flowPlan.backup",
		"diagnostics.network.flowPlan.capacity",
		"diagnostics.network.flowPlan.health",
		"diagnostics.network.flowPlan.lifetime_seconds",
	} {
		field := key[strings.LastIndexByte(key, '.')+1:]
		invalid := bytes.Replace(raw, []byte("{"), []byte(`{"flow_reserve":{"`+field+`":"local"},`), 1)
		if _, err := Decode(invalid); err == nil {
			t.Fatal(key)
		}
		if _, err := DecodeYAML(append(bytes.Clone(y), []byte("\nflow_reserve:\n  "+field+": local\n")...)); err == nil {
			t.Fatal(key)
		}
	}
}
