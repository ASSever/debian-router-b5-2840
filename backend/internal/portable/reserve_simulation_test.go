package portable

import (
	"bytes"
	"strings"
	"testing"
)

func TestBeforeReserveSimulation(t *testing.T) {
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
		"diagnostics.pathpolicy.ReservePolicy.allow_direct",
		"diagnostics.pathpolicy.ReservePolicy.cooldown_ms",
		"diagnostics.pathpolicy.ReservePolicy.down",
		"diagnostics.pathpolicy.ReservePolicy.family",
		"diagnostics.pathpolicy.ReservePolicy.generation",
		"diagnostics.pathpolicy.ReservePolicy.order",
		"diagnostics.pathpolicy.ReservePolicy.protocol",
		"diagnostics.pathpolicy.ReservePolicy.return",
		"diagnostics.pathpolicy.ReservePolicy.scope",
		"diagnostics.pathpolicy.ReservePolicy.ttl_ms",
		"diagnostics.pathpolicy.ReservePolicy.up",
		"diagnostics.pathpolicy.ReserveTarget.id",
		"diagnostics.pathpolicy.ReserveTarget.kind",
		"diagnostics.pathpolicy.ReserveEvent.action",
		"diagnostics.pathpolicy.ReserveEvent.at_ms",
		"diagnostics.pathpolicy.ReserveEvent.family",
		"diagnostics.pathpolicy.ReserveEvent.generation",
		"diagnostics.pathpolicy.ReserveEvent.protocol",
		"diagnostics.pathpolicy.ReserveEvent.sampled_ms",
		"diagnostics.pathpolicy.ReserveEvent.seq",
		"diagnostics.pathpolicy.ReserveEvent.states",
		"diagnostics.pathpolicy.ReserveEvent.target",
		"diagnostics.pathpolicy.ReserveEvent.until_ms",
	} {
		if err != nil || !bytes.Equal(raw, out) || bytes.Contains(y, []byte("reserve_simulation")) || bytes.Contains(out, []byte(key)) {
			t.Fatal(key)
		}
	}
}

func TestWithReserveSimulation(t *testing.T) {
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
		"diagnostics.pathpolicy.ReservePolicy.allow_direct",
		"diagnostics.pathpolicy.ReservePolicy.cooldown_ms",
		"diagnostics.pathpolicy.ReservePolicy.down",
		"diagnostics.pathpolicy.ReservePolicy.family",
		"diagnostics.pathpolicy.ReservePolicy.generation",
		"diagnostics.pathpolicy.ReservePolicy.order",
		"diagnostics.pathpolicy.ReservePolicy.protocol",
		"diagnostics.pathpolicy.ReservePolicy.return",
		"diagnostics.pathpolicy.ReservePolicy.scope",
		"diagnostics.pathpolicy.ReservePolicy.ttl_ms",
		"diagnostics.pathpolicy.ReservePolicy.up",
		"diagnostics.pathpolicy.ReserveTarget.id",
		"diagnostics.pathpolicy.ReserveTarget.kind",
		"diagnostics.pathpolicy.ReserveEvent.action",
		"diagnostics.pathpolicy.ReserveEvent.at_ms",
		"diagnostics.pathpolicy.ReserveEvent.family",
		"diagnostics.pathpolicy.ReserveEvent.generation",
		"diagnostics.pathpolicy.ReserveEvent.protocol",
		"diagnostics.pathpolicy.ReserveEvent.sampled_ms",
		"diagnostics.pathpolicy.ReserveEvent.seq",
		"diagnostics.pathpolicy.ReserveEvent.states",
		"diagnostics.pathpolicy.ReserveEvent.target",
		"diagnostics.pathpolicy.ReserveEvent.until_ms",
	} {
		field := key[strings.LastIndexByte(key, '.')+1:]
		invalid := bytes.Replace(raw, []byte("{"), []byte(`{"reserve_simulation":{"`+field+`":"local"},`), 1)
		if _, err := Decode(invalid); err == nil {
			t.Fatal(key)
		}
		if _, err := DecodeYAML(append(bytes.Clone(y), []byte("\nreserve_simulation:\n  "+field+": local\n")...)); err == nil {
			t.Fatal(key)
		}
	}
}
