package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestBeforeLocalVPNStartup(t *testing.T) {
	// Legacy previews have no authority over these local fields.
	for _, id := range []string{
		"vpn.vpn.startupPolicy.digest",
		"vpn.vpn.startupPolicy.generation",
		"vpn.vpn.startupPolicy.ports",
		"vpn.vpn.startupPolicy.resolver",
		"vpn.vpn.startupPolicy.role",
		"vpn.vpn.startupPolicy.strict",
		"vpn.vpn.startupPolicy.token",
	} {
		t.Run(id, func(t *testing.T) {
			_, m := transferFixture(t)
			check := vpn.Request{Action: "client-check", Config: m.WireGuard.ClientConfig}
			data, e := vpn.Execute(check, roles.Resolver{})
			var preview map[string]any
			if e != nil || json.Unmarshal(data, &preview) != nil || bytes.Contains(data, []byte("startup")) || bytes.Contains(data, []byte("auto")) {
				t.Fatal("old preview acquired startup intent")
			}
			if _, found := preview[strings.TrimPrefix(id, "vpn.vpn.startupPolicy.")]; found && !strings.HasSuffix(id, ".resolver") {
				t.Fatal("unexpected startup metadata")
			}
		})
	}
}

func TestWithLocalVPNStartup(t *testing.T) {
	_, m := transferFixture(t)
	for _, id := range []string{
		"vpn.vpn.startupPolicy.digest",
		"vpn.vpn.startupPolicy.generation",
		"vpn.vpn.startupPolicy.ports",
		"vpn.vpn.startupPolicy.role",
		"vpn.vpn.startupPolicy.strict",
		"vpn.vpn.startupPolicy.token",
		"startup", "auto",
	} {
		field := strings.TrimPrefix(id, "vpn.vpn.startupPolicy.")
		raw, _ := json.Marshal(map[string]any{"action": "client-import", "config": m.WireGuard.ClientConfig, field: "client"})
		if _, e := vpn.Decode(bytes.NewReader(raw)); e == nil {
			t.Fatal("accepted startup intent", field)
		}
	}
	// vpn.vpn.startupPolicy.resolver cannot be granted by the old CLI DNS field.
	check := vpn.Request{Action: "client-check", Config: m.WireGuard.ClientConfig, Resolver: "192.0.2.9"}
	if _, err := vpn.Execute(check, roles.Resolver{}); err == nil {
		t.Fatal("portable preview accepted session DNS")
	}
}

func TestClientBeforeBootGuard(t *testing.T) {
	// Old imports lack both vpn.vpn.bootPolicy.lan and vpn.vpn.bootPolicy.client.
	_, m := transferFixture(t)
	raw, err := json.Marshal(vpn.Request{Action: "client-check", Config: m.WireGuard.ClientConfig})
	if err != nil {
		t.Fatal(err)
	}
	r, err := vpn.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if data, err := vpn.Execute(r, roles.Resolver{}); err != nil || bytes.Contains(data, []byte(`"policy"`)) {
		t.Fatal("old preview acquired a local policy")
	}
}

func TestClientWithBootGuard(t *testing.T) {
	// Neither vpn.vpn.bootPolicy.lan nor vpn.vpn.bootPolicy.client is a portable grant.
	for _, name := range []string{"lan", "client", "policy"} {
		raw, err := json.Marshal(map[string]any{"action": "client-import", "revision": "initial", name: "lan0"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vpn.Decode(bytes.NewReader(raw)); err == nil {
			t.Fatal("import accepted local guard", name)
		}
	}
}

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

func TestClientBeforeSessionResolver(t *testing.T) {
	// Older client-enable messages omit vpn.vpn.Request.resolver.
	r, err := vpn.Decode(bytes.NewBufferString(`{"action":"client-enable","revision":"initial"}`))
	if err != nil || r.Resolver != "" || r.Action != "client-enable" {
		t.Fatal("old enable")
	}
	encoded, err := json.Marshal(r)
	if err != nil || bytes.Contains(encoded, []byte("resolver")) {
		t.Fatal("implicit choice")
	}
}

func TestClientWithSessionResolver(t *testing.T) {
	// vpn.vpn.Request.resolver is a CLI choice for a single activation.
	r, err := vpn.Decode(bytes.NewBufferString(`{"action":"client-enable","revision":"initial","resolver":"10.77.0.53"}`))
	if err != nil || r.Resolver != "10.77.0.53" || vpn.ValidPanelRequest(r) {
		t.Fatal("session resolver")
	}
	r.Action, r.Name, r.Confirm = "export", "sample", true
	if vpn.ValidPanelRequest(r) {
		t.Fatal("panel accepted a CLI field")
	}
	r.Action = "client-check"
	if data, err := vpn.Execute(r, roles.Resolver{}); err == nil || len(data) > 0 {
		t.Fatal("preview accepted session options")
	}
}

func TestClientBeforeDirectConfirmation(t *testing.T) {
	// Older client-disable commands did not carry vpn.vpn.Request.confirm_direct.
	r, err := vpn.Decode(bytes.NewBufferString(`{"action":"client-disable","revision":"current"}`))
	if err != nil || r.ConfirmDirect || r.Action != "client-disable" {
		t.Fatal("old disable")
	}
	encoded, err := json.Marshal(r)
	if err != nil || bytes.Contains(encoded, []byte("confirm_direct")) {
		t.Fatal("implicit direct consent")
	}
}

func TestClientWithDirectConfirmation(t *testing.T) {
	// vpn.vpn.Request.confirm_direct authorizes only an explicit CLI decision.
	r, err := vpn.Decode(bytes.NewBufferString(`{"action":"client-unprotect","revision":"current","confirm_direct":true}`))
	if err != nil || !r.ConfirmDirect || r.Confirm || vpn.ValidPanelRequest(r) {
		t.Fatal("confirmation boundary")
	}
	r.Action, r.Name, r.Revision, r.Confirm = "export", "sample", "initial", true
	if vpn.ValidPanelRequest(r) {
		t.Fatal("confirmation accepted in panel")
	}
	r.Action = "client-check"
	if data, err := vpn.Execute(r, roles.Resolver{}); err == nil || len(data) > 0 {
		t.Fatal("preview accepted confirmation")
	}
}
