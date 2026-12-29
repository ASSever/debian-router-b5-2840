package main

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

func TestBeforeVPNReceipt(t *testing.T) {
	_, m := transferFixture(t)
	data, e := vpn.CheckProfile(vpn.Request{Action: "client-check", Config: m.WireGuard.ClientConfig})
	var preview map[string]any
	if e != nil || json.Unmarshal(data, &preview) != nil {
		t.Fatal("old preview")
	}
	for _, id := range []string{"vpn.router-api.vpnReceipt.action", "vpn.router-api.vpnReceipt.confirm", "vpn.router-api.vpnReceipt.confirm_direct", "vpn.router-api.vpnReceipt.password", "vpn.router-api.vpnReceipt.revision", "vpn.router-api.vpnReceipt.ticket"} {
		if _, ok := preview[strings.TrimPrefix(id, "vpn.router-api.vpnReceipt.")]; ok {
			t.Fatal(id)
		}
	}
}

func TestWithVPNReceipt(t *testing.T) {
	_, m := transferFixture(t)
	before, e := json.Marshal(m.WireGuard)
	if e != nil {
		t.Fatal("transfer")
	}
	var d vpnDrafts
	s := [32]byte{4}
	now := time.Now()
	receipt := vpnReceipt{Action: "client-disable", Revision: strings.Repeat("a", 64), Confirm: true}
	receipt.Ticket = d.prepare(s, now, vpn.Request{Action: receipt.Action, Revision: receipt.Revision})
	defer d.forget(s)
	var transferred map[string]any
	after, e := json.Marshal(m.WireGuard)
	if e != nil || string(before) != string(after) || json.Unmarshal(after, &transferred) != nil {
		t.Fatal("wireguard transfer")
	}
	for _, id := range []string{"vpn.router-api.vpnReceipt.action", "vpn.router-api.vpnReceipt.confirm", "vpn.router-api.vpnReceipt.confirm_direct", "vpn.router-api.vpnReceipt.password", "vpn.router-api.vpnReceipt.revision", "vpn.router-api.vpnReceipt.ticket"} {
		if _, ok := transferred[strings.TrimPrefix(id, "vpn.router-api.vpnReceipt.")]; ok {
			t.Fatal(id)
		}
	}
	var restarted vpnDrafts
	if _, ok := restarted.take(s, now, receipt.Ticket); ok {
		t.Fatal("transferred permission")
	}
}

func TestVPNClientReceiptIsolation(t *testing.T) {
	a := new(api)
	d := &a.vpnDrafts
	now := time.Now()
	s := sha256.Sum256([]byte("test"))
	change := vpn.Request{Action: "client-disable", Revision: strings.Repeat("a", 64)}
	ticket := d.prepare(s, now, change)
	d.Lock()
	old := d.items[s].payload
	d.Unlock()
	if _, ok := d.take([32]byte{1}, now, ticket); ok {
		t.Fatal("wrong session")
	}
	if _, ok := d.take(s, now.Add(vpnPreviewTTL), ticket); ok {
		t.Fatal("expired")
	}
	for _, b := range old {
		if b != 0 {
			t.Fatal("retained")
		}
	}
	ticket = d.prepare(s, now, change)
	next := d.prepare(s, now, change)
	if _, ok := d.take(s, now, ticket); ok {
		t.Fatal("superseded")
	}
	a.revokeVPN("test")
	if _, ok := d.take(s, now, next); ok {
		t.Fatal("after logout")
	}
	ticket = d.prepare(s, now, change)
	var success atomic.Int32
	var wg sync.WaitGroup
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, ok := d.take(s, now, ticket); ok && got == change {
				success.Add(1)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatal("concurrent duplicate")
	}
	for i := range 32 {
		if d.prepare([32]byte{byte(i)}, now, change) == "" {
			t.Fatal("capacity")
		}
	}
	if d.prepare(s, now, change) != "" {
		t.Fatal("unbounded")
	}
	for i := range 32 {
		d.forget([32]byte{byte(i)})
	}
}
func TestVPNStrictForm(t *testing.T) {
	for _, raw := range []string{`{"Action":"enable"}`, `{"action":"enable","action":"disable"}`, `{"action":"enable","name":null}`, `{"change":{}}`, `{}{}`, strings.Repeat(" ", 12289) + "{}"} {
		if readVPNForm(strings.NewReader(raw), new(vpn.Request)) {
			t.Fatal("noncanonical form")
		}
	}
	if !readVPNForm(strings.NewReader(`{ "action": "enable" }`), new(vpn.Request)) {
		t.Fatal("valid form")
	}
}
