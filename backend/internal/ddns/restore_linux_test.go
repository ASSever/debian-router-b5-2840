package ddns

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRestoreDisabled(t *testing.T) {
	p := sampleProfile()
	rev := strings.Repeat("1", 32)
	if _, err := RestoreDisabled([]Profile{p}, rev); err == nil {
		t.Fatal("activated provider")
	}
	p.Enabled = false
	other := p
	other.ID = "second"
	for _, set := range [][]Profile{nil, {p, p}, {p, other}} {
		if _, err := RestoreDisabled(set, rev); err == nil {
			t.Fatal("invalid or duplicate")
		}
	}
	b, err := RestoreDisabled([]Profile{p}, rev)
	var disk settings
	if err != nil || json.Unmarshal(b, &disk) != nil || disk.Revision != rev || len(disk.Profiles) != 1 || disk.Profiles[0].Key != "" || disk.Profiles[0].Profile != p {
		t.Fatal("disabled roundtrip")
	}
}
