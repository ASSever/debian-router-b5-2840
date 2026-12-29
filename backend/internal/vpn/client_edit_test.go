package vpn

import (
	"bytes"
	"encoding/json"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"strings"
	"testing"
)

func TestClientEditKeyIntent(t *testing.T) {
	raw, sel, first := clientFixture(t)
	second, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p, k, err := parseClient(raw, sel)
	if err != nil {
		t.Fatal(err)
	}
	original := clientState{Config: raw, Profile: p, Revision: "one"}
	edit := func(c clientState, action, value string, confirm bool) clientState {
		t.Helper()
		req := Request{Action: "client-edit", Revision: c.Revision, PSKAction: action, PSK: value, Confirm: confirm}
		if ValidPanelRequest(req) {
			t.Fatal("panel accepted secret operation")
		}
		next, err := c.replacement(req)
		if err != nil || next.Profile != p || next.Previous != c.Revision {
			t.Fatal("replacement", action, err)
		}
		next.Revision = c.Revision + "x"
		return next
	}
	one := edit(original, "set", first.String(), true)
	kept := edit(one, "keep", "", false)
	if kept.Config != one.Config {
		t.Fatal("changed original file")
	}
	changed := sel
	changed.Mode = "fallback"
	other, err := one.replacement(Request{Action: "client-edit", Revision: one.Revision, Selection: &changed, PSKAction: "keep"})
	if err != nil || other.Config != one.Config || other.Profile.Selected != changed {
		t.Fatal("selection-only edit", err)
	}
	two := edit(kept, "set", second.String(), true)
	removed := edit(two, "remove", "", true)
	for _, pair := range []struct {
		c   clientState
		psk wgtypes.Key
	}{{original, wgtypes.Key{}}, {kept, first}, {two, second}, {removed, wgtypes.Key{}}} {
		_, keys, e := parseClient(pair.c.Config, sel)
		if e != nil || keys.psk != pair.psk || keys.local != k.local || keys.remote != k.remote {
			t.Fatal("credential mismatch")
		}
		ref, e := profileReference(state{}, pair.c)
		if e != nil || (Transfer{ClientConfig: pair.c.Config}).Recover(ref) != nil {
			t.Fatal("transfer")
		}
		status, err := json.Marshal(ClientStatus{Profile: &p, PSKSet: keys.hasPSK()})
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []wgtypes.Key{first, second, k.local} {
			if bytes.Contains(ref, []byte(secret.String())) || bytes.Contains(status, []byte(secret.String())) {
				t.Fatal("disclosure")
			}
		}
	}
	if strings.Contains(removed.Config, "PresharedKey") || strings.Contains(two.Config, first.String()) {
		t.Fatal("stale directive")
	}
	for _, r := range []Request{
		{PSKAction: "set", PSK: second.String()},
		{PSKAction: "set", Confirm: true},
		{PSKAction: "set", PSK: "********", Confirm: true},
		{PSKAction: "set", PSK: first.String(), Confirm: true},
		{PSKAction: "keep", PSK: second.String()},
		{PSKAction: "keep", Config: raw},
		{PSKAction: "remove"},
		{PSKAction: "remove", PSK: first.String(), Confirm: true},
		{PSKAction: "clear", Confirm: true},
		{Confirm: true},
	} {
		r.Action, r.Revision = "client-edit", one.Revision
		if _, err := one.replacement(r); err == nil || strings.Contains(err.Error(), second.String()) {
			t.Fatal("invalid intent", r.PSKAction)
		}
	}
	for _, cfg := range []string{raw, two.Config} {
		if _, err := one.replacement(Request{Action: "client-import", Config: cfg, Selection: &sel}); err != conflict {
			t.Fatal("implicit change")
		}
	}
	if ValidPanelRequest(Request{Action: "export", Revision: "initial", Name: "test", Confirm: true, PSK: second.String()}) {
		t.Fatal("misplaced key")
	}
}
