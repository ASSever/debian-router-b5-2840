package network

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIGDPermitDeadline(t *testing.T) {
	r := testIGDRegistry(t, testIGDPolicy())
	q := testIGDRequest(igdClient, 40000)
	key := igdKey{igdWAN, "TCP", 40000}
	if r.apply(q) != 0 {
		t.Fatal("issue")
	}
	first := r.grants[key]
	if first.ID == "" || first.Mark&0x80000000 == 0 {
		t.Fatal("missing connection identity")
	}
	for _, tc := range []struct{ remaining, want int }{{600000, 5000}, {5251, 5000}, {4999, 4749}, {251, 1}} {
		batch, err := igdBatch(r.grants, first.Expires.Add(-time.Duration(tc.remaining)*time.Millisecond))
		if err != nil || strings.Count(batch, fmt.Sprintf("timeout %dms", tc.want)) != 3 || !strings.HasPrefix(batch, igdFlush) {
			t.Fatal(tc)
		}
	}
	if _, err := igdBatch(r.grants, first.Expires); err == nil {
		t.Fatal("refreshed beyond deadline")
	}
	if r.apply(q) != 0 || r.grants[key].ID != first.ID || r.grants[key].Mark != first.Mark {
		t.Fatal("renewal changed flow")
	}
	if r.apply(igdRequest{Action: igdDelete, Protocol: "TCP", Source: igdClient, External: 40000}) != 0 ||
		r.apply(q) != 0 || r.grants[key].ID == first.ID || r.grants[key].Mark == first.Mark {
		t.Fatal("recycled permission")
	}
}

func TestIGDStaggeredExpiry(t *testing.T) {
	now := time.Now()
	first := igdKey{igdWAN, "TCP", 40000}
	second := igdKey{igdWAN, "TCP", 40001}
	grants := igdGrants{
		first:  {Expires: now.Add(2 * igdApplyBudget)},
		second: {Expires: now.Add(time.Minute)},
	}
	igdRetire(grants, now)
	if len(grants) != 1 || !grants[second].Expires.Equal(now.Add(time.Minute)) {
		t.Fatal("late refresh or unrelated withdrawal")
	}
}

func TestIGDKernelBudget(t *testing.T) {
	if _, err := igdRunUntil(time.Now().Add(igdApplyBudget), "/usr/bin/sleep", "", "1"); err == nil {
		t.Fatal("late completion acknowledged")
	}
	r := testIGDRegistry(t, testIGDPolicy())
	r.allocate = func() (uint32, error) { return 0, errIGDScope }
	if r.apply(testIGDRequest(igdClient, 40000)) != 501 || len(r.grants) != 0 {
		t.Fatal("mark reservation failure")
	}
}

func TestIGDKernelEvidence(t *testing.T) {
	const snapshot = `{"nftables":[{"table":{"handle":7}},
 {"chain":{}},{"chain":{}},{"rule":{}},{"rule":{}},{"rule":{}},
 {"set":{"name":"active","elem":[{"elem":{"val":2147483649,"timeout":5,"expires":4}}]}},
 {"map":{"name":"tcp_ids","elem":[[{"elem":{"val":40000,"timeout":5,"expires":4}},2147483649]]}},
 {"map":{"name":"tcp_ports","elem":[[{"elem":{"val":40000,"timeout":5,"expires":4}},{"concat":["192.0.2.10",40001]}]]}},
 {"map":{"name":"udp_ports"}},{"map":{"name":"udp_ids"}}]}`
	now := time.Now()
	g := igdGrant{igdKey: igdKey{igdWAN, "TCP", 40000}, Target: igdClient, Internal: 40001, Mark: 2147483649, Expires: now.Add(time.Minute)}
	grants := igdGrants{g.igdKey: g}
	schema, err := igdSchema([]byte(snapshot), 7, grants, now)
	if err != nil || strings.Contains(schema, "expires") {
		t.Fatal("valid snapshot", err)
	}
	for _, change := range [][2]string{
		{`"handle":7`, `"handle":8`}, {"udp_ids", "tcp_ids"}, {"udp_ports", "missing"},
		{`"expires":4`, `"expires":7`}, {`"timeout":5,`, ""}, {"2147483649", "2147483650"},
		{"40000", "40001"}, {"40001", "40000"}, {igdClient, "192.0.2.11"}, {`{"rule":{}},`, ""},
	} {
		raw := strings.Replace(snapshot, change[0], change[1], 1)
		if !json.Valid([]byte(raw)) {
			t.Fatal(change)
		}
		if _, err := igdSchema([]byte(raw), 7, grants, now); err == nil {
			t.Errorf("accepted mismatch %v", change)
		}
	}
	if _, err := igdSchema([]byte(snapshot), 7, nil, now); err == nil {
		t.Fatal("unexpected grants")
	}
	if _, err := igdSchema([]byte(snapshot), 7, grants, g.Expires); err == nil {
		t.Fatal("expiry beyond lease")
	}
}

func TestIGDControlFailsClosed(t *testing.T) {
	r := testIGDRegistry(t, testIGDPolicy())
	s := igdRuntime{registry: r, paused: true}
	if s.apply(testIGDRequest(igdClient, 40000), nil) != 501 {
		t.Fatal("pending transaction")
	}
	s.paused = false
	s.disabled = map[string]bool{igdClient: true}
	if s.apply(testIGDRequest(igdClient, 40000), nil) != 606 {
		t.Fatal("denied owner")
	}
	for _, cmd := range []igdCommand{{Action: "invalid"}, {Action: "freeze", ID: "x"}, {Action: "allow", Source: igdLAN}, {Action: "revoke", Source: igdClient}} {
		if s.control(cmd).State != "unavailable" {
			t.Fatal(cmd)
		}
	}
	if s.control(igdCommand{Action: "revoke", ID: "old"}).State != "stale" || len(r.grants) != 0 {
		t.Fatal("stale receipt")
	}
}
