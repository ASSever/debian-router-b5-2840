package network

import "testing"

func TestNormalizeLANMask(t *testing.T) {
	for _, test := range []struct {
		address string
		want    string
	}{
		{" 192.0.2.1 / 255.255.255.0 ", "192.0.2.1/24"},
		{"192.0.2.1/24", "192.0.2.1/24"},
		{"192.0.2.1/255.0.255.0", ""},
		{"192.0.2.0/255.255.255.0", ""},
		{"192.0.2.1/255.255.255.252", ""},
	} {
		got, err := NormalizeLAN(LANConfig{Address: test.address, PoolStart: " 192.0.2.10 ", PoolEnd: "192.0.2.20 "})
		if test.want == "" {
			if err == nil {
				t.Errorf("accepted %q", test.address)
			}
			continue
		}
		if err != nil || got.Address != test.want || got.PoolStart != "192.0.2.10" || got.PoolEnd != "192.0.2.20" {
			t.Errorf("normalize %q: %+v, %v", test.address, got, err)
		}
		if end := lanEndpoint(got); end.Gateway != "192.0.2.1" || end.Subnet != "192.0.2.0/24" || end.Prefix != 24 {
			t.Errorf("endpoint: %+v", end)
		}
	}
}
