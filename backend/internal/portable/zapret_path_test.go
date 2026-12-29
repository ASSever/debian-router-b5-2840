package portable

import (
	"bytes"
	"strings"
	"testing"
)

func TestBeforeZapBinding(t *testing.T) {
	raw := fixture(t, "full-v1")
	d, e := Decode(raw)
	if e != nil {
		t.Fatal(e)
	}
	out, e := Encode(d)
	if e != nil || !bytes.Equal(raw, out) {
		t.Fatal("prior JSON")
	}
	y, e := EncodeYAML(d)
	if e != nil {
		t.Fatal(e)
	}
	round, e := DecodeYAML(y)
	if e != nil {
		t.Fatal(e)
	}
	for _, key := range []string{
		"zapret.privilegedagent.zapBinding.generation",
		"zapret.privilegedagent.zapBinding.profile",
		"zapret.privilegedagent.zapBinding.revision",
		"zapret.privilegedagent.zapBinding.rule",
	} {
		if round.Sections.Services.Zapret.Profile != "alt11-tcp" || len(round.Sections.Services.Zapret.Exclude) != 1 || bytes.Contains(y, []byte("zapBinding")) {
			t.Fatal(key)
		}
		if !strings.HasSuffix(key, ".profile") && bytes.Contains(bytes.SplitN(bytes.SplitN(raw, []byte(`"zapret": {`), 2)[1], []byte("}"), 2)[0], []byte(strings.TrimPrefix(key, "zapret.privilegedagent.zapBinding."))) {
			t.Fatal(key)
		}
	}
}

func TestWithZapBinding(t *testing.T) {
	raw := fixture(t, "full-v1")
	d, e := Decode(raw)
	if e != nil {
		t.Fatal(e)
	}
	y, e := EncodeYAML(d)
	if e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{
		"zapret.privilegedagent.zapBinding.generation",
		"zapret.privilegedagent.zapBinding.profile",
		"zapret.privilegedagent.zapBinding.revision",
		"zapret.privilegedagent.zapBinding.rule",
	} {
		field := strings.TrimPrefix(id, "zapret.privilegedagent.zapBinding.")
		// A profile is a normal field; a second profile must not grant authority.
		invalid := bytes.Replace(raw, []byte(`"zapret": {`), []byte(`"zapret": {"`+field+`":"local",`), 1)
		if _, e = Decode(invalid); e == nil || bytes.Equal(invalid, raw) {
			t.Fatal(id)
		}
		marker := []byte(`profile: "alt11-tcp"`)
		at := bytes.Index(y, marker)
		if at < 0 {
			t.Fatal("missing YAML profile")
		}
		indent := y[bytes.LastIndexByte(y[:at], '\n')+1 : at]
		invalid = bytes.Replace(y, marker, []byte(field+": local\n"+string(indent)+string(marker)), 1)
		if _, e = DecodeYAML(invalid); e == nil {
			t.Fatal(id)
		}
	}
}
