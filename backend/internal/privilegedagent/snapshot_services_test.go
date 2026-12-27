package privilegedagent

import (
	"bytes"
	"testing"
)

func TestSnapshotServiceReferences(t *testing.T) {
	entries := []RegistryEntry{{ID: "monitor", Installed: true, Enabled: "disabled", State: "inactive", Revision: "omit-me"}, {ID: "proxy", State: "missing"}}
	out, err := servicePolicy(entries, generations{Zapret: "profile.12345678"})
	if err != nil || !bytes.Contains(out, []byte("disabled")) || !bytes.Contains(out, []byte("missing")) || bytes.Contains(out, []byte("omit-me")) {
		t.Fatal("policy", err)
	}
	for _, bad := range [][]RegistryEntry{nil, append(entries, entries[0]), {{ID: "monitor", State: "unavailable"}}, {{ID: "monitor", Installed: true, Enabled: "unknown"}}} {
		if _, err := servicePolicy(bad, generations{}); err == nil {
			t.Fatal("unstable policy")
		}
	}
	for _, test := range []struct{ name, input, marker string }{
		{"wifi", `{"SSID":"lab-9","Security":"wpa3","Channel":9,"Wired":true,"Key":"omit-me","PHY":"omit-me","Interface":"omit-me"}`, "lab-9"},
		{"sqm", `{"Profile":{"mode":"cake","up_kbit":817,"down_kbit":2700,"overhead":16},"Attached":true,"Device":"omit-me"}`, "817"},
	} {
		out, err := runtimeReference(test.name, []byte(test.input))
		if err != nil || !bytes.Contains(out, []byte(test.marker)) || bytes.Contains(out, []byte("omit-me")) {
			t.Fatal(test.name, err)
		}
		for _, bad := range []string{"null", "{}", `{"SSID":"lab","Channel":2,"Security":"open"}`, `{"Attached":false}`} {
			if _, err = runtimeReference(test.name, []byte(bad)); err == nil {
				t.Fatal("incomplete", test.name)
			}
		}
	}
}
