package portable

import (
	"bytes"
	"strings"
	"testing"
)

func TestBeforeLiveEditor(t *testing.T) {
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
		"diagnostics.pathpolicy.EditorPolicy.aliases",
		"diagnostics.pathpolicy.EditorPolicy.groups",
		"diagnostics.pathpolicy.EditorPolicy.rules",
		"diagnostics.pathpolicy.EditorRule.destination",
		"diagnostics.pathpolicy.EditorRule.id",
		"diagnostics.pathpolicy.EditorRule.profile",
		"diagnostics.pathpolicy.EditorRule.protocol",
		"diagnostics.pathpolicy.EditorRule.source",
		"diagnostics.pathpolicy.SourceGroup.id",
		"diagnostics.pathpolicy.SourceGroup.members",
		"diagnostics.pathpolicy.SourceGroup.name",
	} {
		if err != nil || !bytes.Equal(raw, out) || bytes.Contains(y, []byte("path_editor")) || bytes.Contains(out, []byte(key)) {
			t.Fatal(key)
		}
	}
}

func TestWithLiveEditor(t *testing.T) {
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
		"diagnostics.pathpolicy.EditorPolicy.aliases",
		"diagnostics.pathpolicy.EditorPolicy.groups",
		"diagnostics.pathpolicy.EditorPolicy.rules",
		"diagnostics.pathpolicy.EditorRule.destination",
		"diagnostics.pathpolicy.EditorRule.id",
		"diagnostics.pathpolicy.EditorRule.profile",
		"diagnostics.pathpolicy.EditorRule.protocol",
		"diagnostics.pathpolicy.EditorRule.source",
		"diagnostics.pathpolicy.SourceGroup.id",
		"diagnostics.pathpolicy.SourceGroup.members",
		"diagnostics.pathpolicy.SourceGroup.name",
	} {
		field := key[strings.LastIndexByte(key, '.')+1:]
		invalid := bytes.Replace(raw, []byte("{"), []byte(`{"path_editor":{"`+field+`":"local"},`), 1)
		if _, err := Decode(invalid); err == nil {
			t.Fatal(key)
		}
		if _, err := DecodeYAML(append(bytes.Clone(y), []byte("\npath_editor:\n  "+field+": local\n")...)); err == nil {
			t.Fatal(key)
		}
	}
}
