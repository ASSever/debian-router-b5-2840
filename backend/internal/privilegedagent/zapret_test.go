package privilegedagent

import (
	"strings"
	"testing"
)

func TestZapretAllowedOperations(t *testing.T) {
	v := strings.Repeat("a", 64)
	for _, r := range []Request{
		{Operation: "zapret-status"},
		{Operation: "zapret-enable", Zapret: &ZapretChange{Revision: v}},
		{Operation: "zapret-disable", Zapret: &ZapretChange{Revision: v}},
		{Operation: "zapret-profile", Zapret: &ZapretChange{Revision: v, Profile: "alt11-tcp"}},
		{Operation: "zapret-exceptions", Zapret: &ZapretChange{Revision: v, Exceptions: []string{"^one.example", "two.example"}}},
		{Operation: "zapret-exceptions", Zapret: &ZapretChange{Revision: v, Clear: true}},
	} {
		if !validZapRequest(r) {
			t.Fatal(r.Operation)
		}
		r.Interface = "wan"
		if validZapRequest(r) {
			t.Fatal("extra interface")
		}
	}
	for _, c := range []ZapretChange{
		{}, {Revision: v, Profile: "alt11; sh"}, {Revision: v, Exceptions: []string{"a.test", "a.test"}}, {Revision: v, Exceptions: []string{"127.0.0.1"}},
		{Revision: v, Exceptions: []string{"a.test\n--debug"}}, {Revision: v, Clear: true, Exceptions: []string{"a.test"}},
	} {
		for _, op := range []string{"zapret-status", "zapret-enable", "zapret-profile", "zapret-exceptions", "zapret-run"} {
			if ValidZapret(op, &c) {
				t.Fatal(op)
			}
		}
	}
}
