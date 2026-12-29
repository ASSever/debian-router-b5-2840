package portable

import (
	"bytes"
	"strings"
	"testing"
)

func TestBeforeGroupSession(t *testing.T) {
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
		"diagnostics.network.groupRequest.action",
		"diagnostics.network.groupRequest.certificate",
		"diagnostics.network.groupRequest.feed",
		"diagnostics.network.groupRequest.generation",
		"diagnostics.network.groupRequest.group",
		"diagnostics.network.groupRequest.member",
		"diagnostics.network.groupRequest.profile",
	} {
		if err != nil || !bytes.Equal(raw, out) || bytes.Contains(y, []byte("group_session")) || bytes.Contains(out, []byte(key)) {
			t.Fatal(key)
		}
	}
}

func TestWithGroupSession(t *testing.T) {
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
		"diagnostics.network.groupRequest.action",
		"diagnostics.network.groupRequest.certificate",
		"diagnostics.network.groupRequest.feed",
		"diagnostics.network.groupRequest.generation",
		"diagnostics.network.groupRequest.group",
		"diagnostics.network.groupRequest.member",
		"diagnostics.network.groupRequest.profile",
	} {
		field := key[strings.LastIndexByte(key, '.')+1:]
		invalid := bytes.Replace(raw, []byte("{"), []byte(`{"group_session":{"`+field+`":"local"},`), 1)
		if _, err := Decode(invalid); err == nil {
			t.Fatal(key)
		}
		if _, err := DecodeYAML(append(bytes.Clone(y), []byte("\ngroup_session:\n  "+field+": local\n")...)); err == nil {
			t.Fatal(key)
		}
	}
}
