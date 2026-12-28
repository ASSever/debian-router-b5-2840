package privilegedagent

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestPreviewCannotAuthorizeApplication(t *testing.T) {
	q := FileCommand{Action: "preview", Base: strings.Repeat("a", 64), Expires: 1, Document: json.RawMessage("{}")}
	if !q.Valid() {
		t.Fatal("preview rejected")
	}
	q.Action = "apply"
	if q.Valid() {
		t.Fatal("preview accepted as write")
	}
	q.Key, q.Connection = q.Base, q.Base
	if !q.Valid() {
		t.Fatal("application rejected")
	}
	q.Action = "preview"
	if q.Valid() {
		t.Fatal("preview accepted write metadata")
	}
}

func TestConfigurationFileWire(t *testing.T) {
	valid := Request{Operation: "configuration-file", File: &FileCommand{Action: "cancel", ID: strings.Repeat("a", 32)}}
	raw, _ := json.Marshal(valid)
	good := string(raw) + "\n"
	if _, err := decodeRequest(bytes.NewBufferString(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(good, "cancel", "recover", 1),
		strings.Replace(good, "configuration-file", "network-projection", 1),
		strings.Replace(good, "\"action\"", "\"action\":\"status\",\"action\"", 1),
		strings.Replace(good, "\"file\"", "\"File\"", 1),
		strings.Replace(good, "\"action\"", "\"document\":{},\"action\"", 1),
		strings.Replace(good, "\"action\"", "\"path\":\"bad\",\"action\"", 1),
	} {
		if _, err := decodeRequest(bytes.NewBufferString(bad)); err == nil {
			t.Error("accepted invalid request")
		}
	}
}
