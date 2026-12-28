package privilegedagent

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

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
