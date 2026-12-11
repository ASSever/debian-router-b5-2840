package roles

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacyB5Fallback(t *testing.T) {
	got, err := Load(filepath.Join(t.TempDir(), "unprovisioned.json"))
	if err != nil || got != (Resolver{WAN: "enp1s0", LAN: "enp2s0", Management: "wlp3s0"}) {
		t.Fatalf("legacy roles = %+v, %v", got, err)
	}
}

func TestExplicitRolesAndEffectiveWAN(t *testing.T) {
	got, err := decode(strings.NewReader(`{"wan":"uplink0","lan":"home0","management":"console0"}`))
	if err != nil {
		t.Fatal(err)
	}
	for role, name := range map[string]string{"wan": "uplink0", "lan": "home0", "management": "console0"} {
		if device, err := got.Resolve(role); err != nil || device != name {
			t.Errorf("%s: %q, %v", role, device, err)
		}
	}
	for mode, name := range map[string]string{"physical": "uplink0", "pppoe": WANPPP, "vlan": WANVLAN} {
		if actual, err := got.EffectiveWAN(mode); err != nil || actual != name || !got.IsWAN(actual) {
			t.Errorf("%s: %q, %v", mode, actual, err)
		}
	}
	for _, foreign := range []string{"enp1s0", "home0", "console0", ""} {
		if got.IsWAN(foreign) {
			t.Errorf("foreign device %q was allowed as WAN", foreign)
		}
	}
}

func TestRoleConfigurationFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name, input string
		missing     bool
	}{
		{"missing", `{"wan":"uplink0","lan":"home0"}`, true},
		{"duplicate", `{"wan":"uplink0","lan":"home0","management":"uplink0"}`, false},
		{"reserved", `{"wan":"ppp0","lan":"home0","management":"console0"}`, false},
		{"unsafe", `{"wan":"uplink0*","lan":"home0","management":"console0"}`, false},
		{"unknown key", `{"wan":"uplink0","lan":"home0","management":"console0","change":true}`, false},
		{"trailing object", `{"wan":"uplink0","lan":"home0","management":"console0"}{}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := decode(strings.NewReader(test.input))
			if err == nil || errors.Is(err, ErrMissingRole) != test.missing || got != (Resolver{}) {
				t.Fatalf("invalid roles resolved to %+v, %v", got, err)
			}
		})
	}
}
