package privilegedagent

import (
	"bytes"
	"testing"
)

func TestSnapshotReferences(t *testing.T) {
	for _, service := range []string{"ddns", "mqtt", "monitor"} {
		raw := []byte(`{"Key":"omit-me","Profiles":[{"Key":"omit-me"}],"Settings":{"Password":"omit-me"}}`)
		data, err := serviceReference(service, raw)
		if err != nil || bytes.Contains(data, []byte("omit-me")) {
			t.Fatalf("private field in %s reference", service)
		}
		if IsBackupConfig("reference/" + service + ".json") {
			t.Fatal("reference accepted by restore worker")
		}
	}
}
