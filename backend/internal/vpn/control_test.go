package vpn

import (
	"strings"
	"testing"
)

func TestControlAllowlist(t *testing.T) {
	raw, sel, key := clientFixture(t)
	rev := strings.Repeat("a", 64)
	for _, r := range []Request{
		{Action: "client-import", Config: raw, Selection: &sel, Revision: rev},
		{Action: "client-edit", Selection: &sel, PSKAction: "keep", Revision: rev},
		{Action: "client-edit", PSK: key.String(), PSKAction: "set", Confirm: true, Revision: rev},
		{Action: "client-enable", Resolver: "10.77.0.1", Revision: rev},
		{Action: "client-unprotect", ConfirmDirect: true, Revision: rev},
		{Action: "server-auto", Revision: rev}, {Action: "client-auto", Revision: rev}, {Action: "startup-cancel", Revision: rev},
		{Action: "client-rollback", Revision: rev}, {Action: "disable", Revision: rev},
	} {
		if !ValidControl(r) || ValidPanelRequest(r) {
			t.Fatal(r.Action)
		}
		bad := r
		bad.Secret = key.String()
		if ValidControl(bad) {
			t.Fatal("server secret")
		}
		bad = r
		bad.Revision = "initial"
		if ValidControl(bad) {
			t.Fatal("old revision")
		}
	}
	for _, r := range []Request{
		{Action: "client-unprotect"}, {Action: "client-fallback"}, {Action: "client-enable", ConfirmDirect: true},
		{Action: "client-import", Config: raw}, {Action: "client-import", Config: strings.Repeat("x", 4097), Selection: &sel},
		{Action: "client-edit", PSKAction: "keep", PSK: key.String(), Selection: &sel},
		{Action: "client-edit", PSKAction: "remove"}, {Action: "client-edit", PSKAction: "set", PSK: key.String()},
		{Action: "enable", Config: raw}, {Action: "client-enable", Resolver: "::1"}, {Action: "repair-guard"},
		{Action: "export", Confirm: true}, {Action: "reset-invalid"}, {Action: "restore"}, {Action: "rollback"},
	} {
		r.Revision = rev
		if ValidControl(r) {
			t.Fatal("unexpected permission", r.Action)
		}
	}
}
