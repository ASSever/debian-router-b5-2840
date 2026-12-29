package vpn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func clientFixture(t *testing.T) (string, Selection, wgtypes.Key) {
	t.Helper()
	local, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("[Interface]\nAddress = 10.77.0.2/32\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0", local, remote.PublicKey()),
		Selection{IPv4: netip.MustParseAddr("192.0.2.100"), MAC: "02:00:00:00:01:02", Mode: "kill"}, psk
}

func TestVPNClientProfileCorpus(t *testing.T) {
	raw, s, psk := clientFixture(t)
	withPSK := raw + "\nPresharedKey = " + psk.String()
	old := strings.NewReplacer("10.77.0.2/32", "fd77::2/128, 10.77.0.2/32\nDNS = 10.77.0.1", "0.0.0.0/0", "::/0, 0.0.0.0/0").Replace(raw) + "\nPersistentKeepalive = 25"
	dual := s
	dual.IPv6 = netip.MustParseAddr("2001:db8:64:1::100")
	for _, tc := range []struct {
		name, body        string
		sel               Selection
		v6, shared, ready bool
	}{
		{"IPv4 only", raw, s, false, false, false},
		{"peer with PSK", withPSK, s, false, true, false},
		{"IPv4 with dual LAN", raw, dual, false, false, false},
		{"old pair", old, dual, true, false, true},
		{"old with PSK", old + "\nPresharedKey=" + psk.String(), dual, true, true, false},
		{"no keepalive", strings.Split(old, "\nPersistentKeepalive")[0], dual, true, false, false},
		{"no DNS", strings.Replace(old, "DNS = 10.77.0.1\n", "", 1), dual, true, false, false},
		{"CRLF", strings.ReplaceAll("# test\n"+old, "\n", "\r\n"), dual, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, k, err := parseClient(tc.body, tc.sel)
			if err != nil || !p.Valid() || p.Tunnel6.IsValid() != tc.v6 || p.runnable(k) != tc.ready || (k.psk == psk) != tc.shared {
				t.Fatal("profile contract", err)
			}
			if !tc.v6 && (p.Keepalive != 0 || p.DNS.IsValid() || p.Allowed != default4) {
				t.Fatal("invented defaults")
			}
			req := Request{Action: "client-check", Config: tc.body, Selection: &tc.sel}
			data, err := Execute(req, roles.Resolver{})
			if err != nil || ValidPanelRequest(req) {
				t.Fatal("CLI boundary", err)
			}
			var check struct {
				Profile ClientProfile `json:"profile"`
				Shared  bool          `json:"preshared_key_set"`
				Ready   bool          `json:"runtime_format"`
			}
			if json.Unmarshal(data, &check) != nil || check.Profile != p || check.Shared != tc.shared || check.Ready != tc.ready {
				t.Fatal("readback")
			}
			for _, key := range []wgtypes.Key{k.local, k.remote, psk} {
				if bytes.Contains(data, []byte(key.String())) {
					t.Fatal("key in preview")
				}
			}
			input := clientState{Revision: "disabled", Profile: p, Config: tc.body}
			saved, err := json.Marshal(input)
			var restored clientState
			if err != nil || json.Unmarshal(saved, &restored) != nil || restored != input {
				t.Fatal("generation round trip")
			}
			ref, err := profileReference(state{}, restored)
			if err != nil || bytes.Contains(ref, []byte(psk.String())) || bytes.Contains(ref, []byte(k.local.String())) {
				t.Fatal("unsafe reference", err)
			}
			material := Transfer{ClientConfig: restored.Config}
			if err := material.Recover(ref); err != nil {
				t.Fatal("protected transfer", err)
			}
			if !tc.ready && !errors.Is(input.start(roles.Resolver{}), invalid) {
				t.Fatal("incomplete runtime must fail before preflight")
			}
		})
	}
	if _, err := checkClient(Request{Action: "client-check", Config: old}); err != nil {
		t.Fatal("file without selection", err)
	}
	if _, err := checkClient(Request{Action: "client-check", Config: old, Selection: &s}); err == nil {
		t.Fatal("dual requires LAN v6")
	}
	if _, err := checkClient(Request{Action: "client-check", Config: raw, Confirm: true}); err == nil {
		t.Fatal("extra authorization")
	}
}

func TestVPNClientInvalidLines(t *testing.T) {
	body, sel, psk := clientFixture(t)
	key := psk.String()
	for _, tc := range []struct{ from, to, want string }{
		{"/32", "/24", "line 2 Address invalid"},
		{"/32", "/33", "line 2 Address invalid_prefix"},
		{"/32", "/32, 10.0.0.2/32", "line 2 Address invalid_prefix"},
		{"10.77.0.2/32", "fd77::2/128", "line 2 Address invalid"},
		{"/32", "/32, fd77::2/128", "line 7 AllowedIPs invalid"},
		{"0.0.0.0/0", "0.0.0.0/1", "line 7 AllowedIPs invalid"},
		{"0.0.0.0/0", "0.0.0.0/0, ::/0", "line 7 AllowedIPs invalid"},
		{"0.0.0.0/0", "0.0.0.0/0, 0.0.0.0/0", "line 7 AllowedIPs invalid_prefix"},
		{"198.51.100.1", "example.invalid", "line 6 Endpoint invalid"},
		{"[Peer]", "MTU = 1420\n[Peer]", "line 4 MTU unsupported"},
		{"[Peer]", "PostUp = " + key + "\n[Peer]", "line 4 PostUp unsupported"},
		{"[Peer]", "DNS = search.invalid\n[Peer]", "line 4 DNS invalid"},
		{"[Peer]", "PrivateKey = " + key + "\n[Peer]", "line 4 PrivateKey duplicate"},
		{"[Peer]", "[Peer]\n[Peer]", "line 5 [Peer] unexpected_section"},
		{"[Peer]", "[Peer]\nPresharedKey = masked", "line 5 PresharedKey invalid"},
		{"[Peer]", "[Peer]\nPresharedKey = " + key + "\nPresharedKey = " + key, "line 6 PresharedKey duplicate"},
		{"[Peer]", "[Peer]\nPersistentKeepalive = 0", "line 5 PersistentKeepalive invalid"},
		{"[Peer]", "[Peer]\nPersistentKeepalive = 121", "line 5 PersistentKeepalive invalid"},
		{"[Peer]", key + "\n[Peer]", "line 4 directive unsupported"},
		{"[Peer]", strings.Repeat("x", 4097), "line 1 config invalid"},
	} {
		raw := strings.Replace(body, tc.from, tc.to, 1)
		p, k, err := parseClient(raw, sel)
		if !errors.Is(err, invalid) || err.Error() != "invalid_vpn_request: "+tc.want || p != (ClientProfile{}) || k != (credentials{}) {
			t.Errorf("wrong rejection for %s", tc.want)
		}
	}
}
