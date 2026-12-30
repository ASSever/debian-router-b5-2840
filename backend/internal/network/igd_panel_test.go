package network

import (
	"crypto/rand"
	"strings"
	"testing"
)

func TestIGDPanelMutation(t *testing.T) {
	rev := strings.Repeat("a", 64)
	id := rand.Text()
	for _, q := range []IGDChange{
		{Action: "enable", Revision: rev, Confirm: true},
		{Action: "disable", Revision: rev, Confirm: true},
		{Action: "allow", Revision: rev, Device: "a", Confirm: true},
		{Action: "deny", Revision: rev, Device: "b", Confirm: true},
		{Action: "revoke", Revision: rev, ID: id, Confirm: true},
		{Action: "reset", Revision: rev, Confirm: true},
	} {
		if !q.Valid() {
			t.Fatal(q.Action)
		}
		for _, modify := range []func(*IGDChange){
			func(c *IGDChange) { c.Confirm = false },
			func(c *IGDChange) { c.Revision = "old" },
			func(c *IGDChange) { c.Action = "status" },
			func(c *IGDChange) { c.Device = "wan" },
			func(c *IGDChange) { c.ID = "foreign" },
		} {
			bad := q
			modify(&bad)
			if bad.Valid() {
				t.Errorf("accepted invalid %s", q.Action)
			}
		}
	}
}
func TestIGDPolicyIsOptIn(t *testing.T) {
	var p *IGDPermissions
	if p.allowed(igdClient) {
		t.Fatal("missing policy")
	}
	p = &IGDPermissions{ClientA: true}
	if !p.allowed(igdClient) || p.allowed("192.0.2.11") || p.allowed(igdExternal) {
		t.Fatal("incorrect source permissions")
	}
}
