package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestClientBeforePSKEdit(t *testing.T) {
	// vpn.vpn.Request.preshared_key and vpn.vpn.Request.psk_action were absent.
	_, m := transferFixture(t)
	raw, err := json.Marshal(map[string]string{"action": "client-check", "config": m.WireGuard.ClientConfig})
	if err != nil {
		t.Fatal(err)
	}
	r, err := vpn.Decode(bytes.NewReader(raw))
	if err != nil || r.PSK != "" || r.PSKAction != "" || r.Config != m.WireGuard.ClientConfig {
		t.Fatal("old profile")
	}
	data, err := vpn.Execute(r, roles.Resolver{})
	if err != nil || !bytes.Contains(data, []byte(`"preshared_key_set":false`)) {
		t.Fatal("old profile check", err)
	}
	encoded, err := json.Marshal(r)
	if err != nil || bytes.Contains(encoded, []byte("preshared_key")) || bytes.Contains(encoded, []byte("psk_action")) {
		t.Fatal("unexpected edit")
	}
}

func TestClientWithPSKEdit(t *testing.T) {
	// vpn.vpn.Request.preshared_key is private, vpn.vpn.Request.psk_action is ephemeral.
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"action": "client-edit", "psk_action": "set", "preshared_key": psk.String(), "confirm_secret": true})
	if err != nil {
		t.Fatal(err)
	}
	r, err := vpn.Decode(bytes.NewReader(body))
	if err != nil || r.PSKAction != "set" || r.PSK != psk.String() || !r.Confirm || vpn.ValidPanelRequest(r) {
		t.Fatal("edit boundary")
	}
	for _, field := range []vpn.Request{{PSKAction: "remove"}, {PSK: psk.String()}} {
		field.Action, field.Name, field.Revision, field.Confirm = "export", "sample", "initial", true
		if vpn.ValidPanelRequest(field) {
			t.Fatal("accepted private CLI field on panel")
		}
		field.Action = "client-check"
		if data, err := vpn.Execute(field, roles.Resolver{}); err == nil || len(data) != 0 || bytes.Contains([]byte(err.Error()), []byte(psk.String())) {
			t.Fatal("unsafe check")
		}
	}
}
