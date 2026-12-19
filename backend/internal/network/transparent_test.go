package network

import (
	"net/netip"
	"strings"
	"testing"
)

func TestTransparent(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
	a := netip.MustParseAddr
	p := transparentPolicy{Client: a("192.0.2.2"), Proxy: a("198.51.100.1"), Block: a("198.51.100.2"), Group: "lab", Seconds: 20}
	if p.validate(lan, lan) != nil {
		t.Fatal("valid policy")
	}
	for _, key := range []string{"192.0.2.1", "192.0.2.255", "192.0.2.0", "203.0.113.1", "::1"} {
		q := p
		q.Client = a(key)
		if q.validate(lan, lan) == nil {
			t.Fatal(key)
		}
	}
	for _, key := range []string{"127.0.0.1", "169.254.0.1", "192.0.2.3", "10.0.0.2", "::1"} {
		q := p
		q.Block = a(key)
		if q.validate(lan, lan) == nil {
			t.Fatal(key)
		}
	}
	rules := (tunPlan{Policy: p, lan: "lan", position: "8"}).nft()
	if strings.Contains(rules, "output") || !strings.Contains(rules, "0x10000000") || !strings.Contains(rules, "198.51.100.2 counter drop") {
		t.Fatal(rules)
	}
}

func TestTransparentDNAT(t *testing.T) {
	if hasDNAT("iifname @wan_devices ct status dnat counter drop") || !hasDNAT("tcp dport 90 dnat to 192.0.2.2") {
		t.Fatal("distinguish standard guard and translation")
	}
}

func TestTransparentDual(t *testing.T) {
	a := netip.MustParseAddr
	lan := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8:1::1/64")}
	d := dualTargets{Client: a("2001:db8:1::2"), Proxy: a("2001:db8:2::2"), Block: a("2001:db8:2::3"), MAC: "02:00:00:00:00:01"}
	p := transparentPolicy{Client: a("192.0.2.2"), Proxy: a("198.51.100.1"), Block: a("198.51.100.2"), Group: "lab", Seconds: 20, Dual: &d}
	if err := p.validate(lan, lan); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"::1", "fe80::2%lan", "ff02::1", "fd00::2", "::ffff:198.51.100.2", "2001:db8:1::4", "2001:db8:2::3"} {
		q := d
		q.Proxy = a(key)
		p.Dual = &q
		if p.validate(lan, lan) == nil {
			t.Fatal(key)
		}
	}
	for _, key := range []string{"2001:db8:1::1", "2001:db8:1::", "2001:db8:3::2", "192.0.2.5"} {
		q := d
		q.Client = a(key)
		p.Dual = &q
		if p.validate(lan, lan) == nil {
			t.Fatal(key)
		}
	}
	for _, key := range []string{"", "00:00:00:00:00:00", "01:00:00:00:00:01", "02:00:00:00:00:01 drop"} {
		q := d
		q.MAC = key
		p.Dual = &q
		if p.validate(lan, lan) == nil {
			t.Fatal(key)
		}
	}
	p.Dual = &d
	if p.validate(append(lan, netip.MustParsePrefix("fd00:100::2/64")), lan) == nil {
		t.Fatal("TUN overlap")
	}
	rules := (tunPlan{Policy: p, lan: "lan", position: "8"}).nft()
	if strings.Count(rules, "ct count over 128") != 2 || strings.Count(rules, "counter return") != 2 || strings.Count(rules, "counter accept") != 4 || !strings.HasSuffix(rules, "guard oifname \"b5tun\" counter drop\n") {
		t.Fatal(rules)
	}
}

func TestPathSelection(t *testing.T) {
	a := netip.MustParseAddr
	lan := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8:1::1/64")}
	p := transparentPolicy{Client: a("192.0.2.2"), Proxy: a("198.51.100.1"), Block: a("198.51.100.2"), Group: "lab", Seconds: 60,
		Dual:  &dualTargets{Client: a("2001:db8:1::2"), Proxy: a("2001:db8:2::1"), Block: a("2001:db8:2::2"), MAC: "02:00:00:00:00:01"},
		Paths: &pathTargets{Direct: a("198.51.100.3"), Zapret: a("198.51.100.4"), Direct6: a("2001:db8:2::3")}}
	if err := p.validate(lan, lan); err != nil {
		t.Fatal(err)
	}
	plan := tunPlan{Policy: p, Paths: p.pathRules(), lan: "lan", wan: "wan", position: "8"}
	rules := plan.nft()
	if len(plan.Paths) != 7 || strings.Count(rules, "queue num 62232") != 1 || strings.Contains(rules, "bypass") || strings.Contains(rules, "hook input") || !strings.Contains(rules, "ip6 daddr 2001:db8:2::3 oifname \"wan\"") {
		t.Fatal(rules)
	}
	for _, x := range []netip.Addr{p.Proxy, p.Block, p.Client, p.Paths.Direct, p.Paths.Direct6, {}, a("127.0.0.1")} {
		p.Paths.Zapret = x
		if p.validate(lan, lan) == nil {
			t.Fatal(x)
		}
	}
	p.Dual = nil
	if p.validate(lan, lan) == nil {
		t.Fatal("missing dual")
	}
}
