package privilegedagent

import (
	"bytes"
	"testing"
)

func TestSnapshotReferences(t *testing.T) {
	for _, service := range []string{"ddns", "mqtt", "monitor"} {
		raw := []byte(`{"Revision":"rev3","interval_seconds":91,"targets":[{"name":"web"}],"Key":"omit-me","Profiles":[{"enabled":false,"id":"lab","Key":"omit-me"}],"Settings":{"enabled":false,"topic_prefix":"quiet","Password":"omit-me"}}`)
		data, err := serviceReference(service, raw)
		if err != nil || bytes.Contains(data, []byte("omit-me")) {
			t.Fatalf("private field in %s reference", service)
		}
		marker := map[string]string{"ddns": "lab", "mqtt": "quiet", "monitor": "web"}[service]
		if !bytes.Contains(data, []byte(marker)) || service != "monitor" && !bytes.Contains(data, []byte(`"enabled":false`)) {
			t.Fatal("missing profile", service)
		}
		for _, bad := range []string{"null", "{}", "{"} {
			if _, err := serviceReference(service, []byte(bad)); err == nil {
				t.Fatal("empty replacement", service)
			}
		}
		if IsBackupConfig("reference/" + service + ".json") {
			t.Fatal("reference accepted by restore worker")
		}
	}
}
