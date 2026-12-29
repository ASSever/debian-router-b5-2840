package portable

import (
	"bytes"
	"reflect"
	"testing"
)

func TestVPNClientFamilies(t *testing.T) {
	d, err := Decode(fixture(t, "paired-v1"))
	if err != nil {
		t.Fatal(err)
	}
	c := d.Sections.Services.VPN.Client
	old := *c
	round := func() {
		t.Helper()
		raw, err := Encode(d)
		if err != nil || bytes.Contains(raw, []byte("invalid IP")) {
			t.Fatal("JSON", err)
		}
		doc, err := Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		yaml, err := EncodeYAML(doc)
		if err != nil {
			t.Fatal(err)
		}
		back, err := DecodeYAML(yaml)
		if err != nil || !reflect.DeepEqual(back.Sections.Services.VPN.Client, c) {
			t.Fatal("YAML", err)
		}
	}
	round()
	c.Tunnel6, c.IPv6, c.DNS, c.Keepalive, c.Allowed = "", "", "", 0, "0.0.0.0/0"
	round()
	for _, edit := range []func(*VPNClient){
		func(v *VPNClient) { v.Tunnel6 = old.Tunnel6 },
		func(v *VPNClient) { v.IPv6 = "bad" },
		func(v *VPNClient) { v.Tunnel4 = old.Tunnel6 },
		func(v *VPNClient) { v.Allowed = old.Allowed },
		func(v *VPNClient) { v.DNS = old.Tunnel6 },
		func(v *VPNClient) { v.Keepalive = -1 },
	} {
		bad := *c
		edit(&bad)
		if bad.valid() {
			t.Fatal("accepted inconsistent client")
		}
	}
	*c = old
	round()
}
