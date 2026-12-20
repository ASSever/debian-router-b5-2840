package wifiap

import (
	"slices"
	"strings"
	"testing"
)

const sample = `Supported interface modes:
 * managed
 * AP
 * AP/VLAN
 * CCMP-128 (00-0f-ac:4)
 * 2412.0 MHz [1] (20.0 dBm)
 * 2467.0 MHz [12] (20.0 dBm) (no IR)
 * 5180 MHz [36] (20.0 dBm)
 * 5260 MHz [52] (20.0 dBm) (radar detection)
 * 5300 MHz [60] (disabled)
 * 5955 MHz [1] (20.0 dBm)
valid interface combinations:
 * #{ managed } <= 1, #{ AP } <= 1,
   total <= 2, #channels <= 1
 Device supports SAE with AUTHENTICATE command`

func TestRadio(t *testing.T) {
	r := capabilities(sample)
	if !r.AP || !r.CCMP || !r.SAE || !slices.Equal(r.Channels, []int{1, 36}) || len(r.Combinations) != 2 {
		t.Fatal(r)
	}
	if capabilities("* AP/VLAN").AP {
		t.Fatal("AP/VLAN is not AP")
	}
	for _, bad := range []string{"-h", "foo/bar", "..", "x\nlo"} {
		if _, e := inspect(bad); e == nil {
			t.Fatal(bad)
		}
	}
}

func TestProfile(t *testing.T) {
	r := capabilities(sample)
	r.Revision = "current"
	r.Interface = "wlan2"
	p := Profile{Interface: "wlan2", Revision: "current", SSID: "Guest", Security: "wpa3", Channel: 1}
	if e := p.validate(r); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*Profile, *Radio){
		func(p *Profile, r *Radio) { p.Revision = "stale" },
		func(p *Profile, r *Radio) { p.Interface = "other" },
		func(p *Profile, r *Radio) { r.Management = true },
		func(p *Profile, r *Radio) { r.Reason = "radio_busy"; p.Wired = true },
		func(p *Profile, r *Radio) { p.SSID = "foo\nbridge=bad" },
		func(p *Profile, r *Radio) { p.SSID = strings.Repeat("x", 33) },
		func(p *Profile, r *Radio) { p.Security = "open" },
		func(p *Profile, r *Radio) { p.Channel = 52 },
		func(p *Profile, r *Radio) { r.SAE = false },
	} {
		candidate, radio := p, r
		change(&candidate, &radio)
		if candidate.validate(radio) == nil {
			t.Fatalf("accepted %#v %#v", candidate, radio)
		}
	}
	for _, security := range []string{"wpa2", "wpa3"} {
		p.Security = security
		for _, bad := range []string{"", "short", "123456789012\nfoo", "123456789012|id=foo", strings.Repeat("x", 64)} {
			if _, e := render(p, []byte(bad)); e == nil {
				t.Fatal("accepted invalid credential")
			}
		}
		cfg, e := render(p, []byte(strings.Repeat("p", 20)))
		if e != nil || !strings.Contains(cfg, "ap_isolate=1\n") || !strings.Contains(cfg, "rsn_pairwise=CCMP\n") || !strings.Contains(cfg, "wps_state=0\n") {
			t.Fatal("missing isolation or CCMP")
		}
		if security == "wpa3" && (!strings.Contains(cfg, "ieee80211w=2\n") || strings.Contains(cfg, "WPA-PSK")) {
			t.Fatal("WPA3 downgrade")
		}
	}
}

func TestSoleRadio(t *testing.T) {
	busy := "phy#3\n Unnamed/non-netdev interface\n Interface wlan3\n"
	idle := "phy#2\n Interface wlan2\n"
	if !soleRadio(busy+idle, "phy2", "wlan2") || soleRadio(busy+idle, "phy3", "wlan3") || soleRadio(idle+" Interface wlan4", "phy2", "wlan2") || soleRadio("", "phy2", "wlan2") {
		t.Fatal("unsafe device inventory")
	}
}
