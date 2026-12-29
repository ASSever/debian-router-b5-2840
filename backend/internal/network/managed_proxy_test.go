package network

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

const sampleGrant = `{"policy":{"client":"192.0.2.100","proxy":"198.51.100.2","block":"198.51.100.3","group":"lab","seconds":0,"dual":{"client":"2001:db8:1::100","proxy":"2001:db8:3::2","block":"2001:db8:3::3","mac":"02:00:00:00:00:01"}}}`

func TestManagedGrant(t *testing.T) {
	for _, bad := range []string{
		sampleGrant + sampleGrant, strings.Replace(sampleGrant, `"seconds":0`, `"seconds":900`, 1),
		strings.Replace(sampleGrant, `"policy":`, `"policy":{},"policy":`, 1),
		strings.Replace(sampleGrant, `"group":`, `"unknown":true,"group":`, 1),
		strings.Replace(sampleGrant, `"lab"`, `"lab;flush"`, 1),
		strings.Replace(sampleGrant, "02:00", "03:00", 1),
		strings.Replace(sampleGrant, "198.51.100.2", "127.0.0.1", 1),
		strings.Replace(sampleGrant, "2001:db8:3::2", "::1", 1),
		strings.Repeat(" ", 4096) + sampleGrant,
	} {
		if _, e := decodeManaged(strings.NewReader(bad)); e == nil {
			t.Fatal("unsafe managed grant")
		}
	}
	g, e := decodeManaged(strings.NewReader(sampleGrant))
	if e != nil {
		t.Fatal(e)
	}
	g.LAN = "edge0"
	g.Source = "group:family"
	s := g.snapshot()
	key := "edge0/" + g.Policy.Dual.MAC
	s.Sources = &pathpolicy.SourceMap{Generation: 1, Ingress: g.LAN, Complete: true, At: 100,
		Groups:       []pathpolicy.SourceGroup{{ID: "family", Name: "family", Members: []string{key}}},
		Observations: []pathpolicy.Observation{{Key: key, Seen: 95, Until: 120, IP: g.Policy.Client.String(), Origin: "arp"}}}
	if got := g.lifetimes(s, 100); got != [2]int64{19, 0} {
		t.Fatal(got)
	}
	s.Sources.Complete = false
	if got := g.lifetimes(s, 100); got != [2]int64{} {
		t.Fatal("missing source", got)
	}
	s.Sources.Complete = true
	g.Domain = "example.test"
	if got := g.lifetimes(s, 100); got != [2]int64{} {
		t.Fatal("missing DNS", got)
	}
}

func TestManagedProtectionExact(t *testing.T) {
	g, e := decodeManaged(strings.NewReader(sampleGrant))
	if e != nil {
		t.Fatal(e)
	}
	g.LAN = "edge0"
	g.Revision = strings.Repeat("1", 64)
	readback := fmt.Sprintf(`table inet b5_proxy_lock {
 set generation { type mark size 1 }
 set ready0 { type ipv4_addr size 4 flags timeout }
 set bound0 { type ipv4_addr size 4 flags timeout }
 set ready1 { type ipv6_addr size 4 flags timeout }
 set bound1 { type ipv6_addr size 4 flags timeout }
 chain %s { }
 chain guard {
  type filter hook forward priority -155; policy accept;
  iifname "edge0" oifname "b5tun" ether saddr 02:00:00:00:00:01 ip saddr 192.0.2.100 meta l4proto { tcp, udp } ip daddr @ready0 counter return
  iifname "edge0" oifname "b5tun" ether saddr 02:00:00:00:00:01 ip6 saddr 2001:db8:1::100 meta l4proto { tcp, udp } ip6 daddr @ready1 counter return
  ether saddr 02:00:00:00:00:01 counter drop
  ip saddr 192.0.2.100 counter drop
  ip6 saddr 2001:db8:1::100 counter drop
 }
}`, g.owner())
	if !g.matchesShield(readback) {
		t.Fatal("valid shield")
	}
	for from, to := range map[string]string{"hook forward": "hook input", "-155": "-154", "policy accept;": "policy accept; return", "counter drop": "counter accept", "@ready1": "@bound1", g.owner(): "unknown"} {
		if g.matchesShield(strings.Replace(readback, from, to, 1)) {
			t.Fatal(from)
		}
	}
}
