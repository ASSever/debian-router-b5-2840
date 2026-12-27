package vpn

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestVPNClient(t *testing.T) {
	a, _ := privateKey("")
	b, _ := privateKey("")
	s := Selection{netip.MustParseAddr("192.0.2.100"), netip.MustParseAddr("2001:db8:64:1::100"), "02:00:00:00:01:02", "kill"}
	body := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.77.0.2/32, fd77::2/128
DNS = 10.77.0.1
[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.1:51820
PersistentKeepalive = 25`, a, b.PublicKey())
	p, _, e := parseClient(body, s)
	if e != nil {
		t.Fatal(e)
	}
	ref, err := profileReference(state{}, clientState{Profile: p, Config: body, Revision: "disabled"})
	if err != nil || strings.Contains(string(ref), a.String()) || !strings.Contains(string(ref), b.PublicKey().String()) || !strings.Contains(string(ref), "disabled") {
		t.Fatal("disabled VPN reference", err)
	}
	if _, err = profileReference(state{}, clientState{Profile: p, Config: "broken"}); err == nil {
		t.Fatal("missing client key")
	}
	data, _ := json.Marshal(ClientStatus{Profile: &p})
	if strings.Contains(string(data), a.String()) || strings.Contains(string(data), b.PublicKey().String()) {
		t.Fatal("keys in status")
	}
	for _, bad := range []string{"PostUp = id", "PreDown = true", "DNS = 10.0.0.1", "[Peer]", "Table = auto", "SaveConfig = true", "AllowedIPs = ::/0"} {
		if _, _, e := parseClient(body+"\n"+bad, s); e == nil {
			t.Fatal(bad)
		}
	}
	for old, v := range map[string]string{"::/0": "::/1", "/32": "/24", "198.51.100.1": "localhost", "10.77.0.1": "127.0.0.1", " = 25": " = 0", "10.77.0.2": "192.0.2.100"} {
		if _, _, e := parseClient(strings.Replace(body, old, v, 1), s); e == nil {
			t.Fatal(old)
		}
	}
}
