package network

import (
	"maps"
	"reflect"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func TestProjectionDetectsFlushedChain(t *testing.T) {
	raw := []byte("chain input {\n accept\n}\nchain forward {\n drop\n}\nchain postrouting {\n masquerade\n}\n")
	live := `{"nftables":[{"chain":{"name":"input","hook":"input"}},{"chain":{"name":"forward","hook":"forward"}},{"chain":{"name":"postrouting","hook":"postrouting"}},{"rule":{"chain":"input"}},{"rule":{"chain":"postrouting","expr":[{"masquerade":null}]}}`
	if observedChains(raw, []byte(live+"]}")) || !observedChains(raw, []byte(live+`,{"rule":{"chain":"forward"}}]}`)) {
		t.Fatal("failed to distinguish flush")
	}
}

func TestProjectionOwnerCompleteness(t *testing.T) {
	names := roles.Active()
	lan := testLANVLAN()
	line := wanLineProfile{Baseline: wanLinkSettings{MAC: "02:11:22:33:44:55", MTU: 1500}, Config: WANLineConfig{VLANID: 53, Priority: 2, MTU: 1450}, Provider: &WANProviderConfig{ClientID: "mac", DNSMode: "auto"}}
	files := profileFixture(lan, &line)
	c, err := configuredLinks(files, names)
	if err != nil || c.owners(files) != nil || c.Mode != "dhcp" || c.Static != nil || !reflect.DeepEqual(c.LAN, lan) || !reflect.DeepEqual(c.Provider, line.Provider) || !reflect.DeepEqual(*c.Line, line.Config) || c.Enabled || len(c.Reservations) != 0 {
		t.Fatal("owner projection", err)
	}
	for _, name := range []string{wanBase, lanBase, hostsFile} {
		hidden := maps.Clone(files)
		delete(hidden, ProfileDirectory+name)
		if _, err := configuredLinks(hidden, names); err == nil {
			t.Error("missing", name)
		}
	}
	for _, name := range []string{"lan-dns-settings.json", "firewall.json", "firewall-rules.json", "routing.json"} {
		for _, raw := range []string{"null", "{", "{}", `{"unknown":true}`} {
			bad := maps.Clone(files)
			bad[stateDir+name] = []byte(raw)
			var got ConfirmedNetwork
			got.LAN = lan
			if got.owners(bad) == nil {
				t.Error("unknown owner", name)
			}
		}
	}
}
