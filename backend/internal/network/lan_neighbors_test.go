package network

import (
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestParseLANNeighbors(t *testing.T) {
	device := &net.Interface{Name: "enp2s0", Index: 42}
	observed := time.Unix(1700000000, 0)
	source := []byte(`[
		{"dst":"192.0.2.100","dev":"enp2s0","lladdr":"02:00:00:00:00:01","state":["REACHABLE"]},
		{"dst":"fe80::100","lladdr":"02:00:00:00:00:01","state":["STALE"]},
		{"dst":"2001:db8::100","lladdr":"02:00:00:00:00:01","state":["NEW_STATE"]},
		{"dst":"2001:db8::200","state":["FAILED"]},
		{"dst":"2001:db8::201"},
		{"dst":"192.0.2.100","state":["STALE"]},
		{"dst":"198.51.100.1","dev":"enp1s0","state":["REACHABLE"]},
		{"dst":"203.0.113.1","dev":"wlp3s0","state":["STALE"]},
		{"dst":"ff02::1"},{"dst":"fe80::2%wlp3s0"},{"dst":"invalid"}
	]`)
	got, err := parseLANNeighbors(source, device, observed)
	if err != nil || len(got.Entries) != 5 || got.Truncated || !got.ObservedAt.Equal(observed) {
		t.Fatalf("unexpected snapshot: %+v (%v)", got, err)
	}
	if got.Entries[0] != (LANNeighbor{Address: "192.0.2.100", IFIndex: 42, MAC: "02:00:00:00:00:01", State: "REACHABLE"}) ||
		got.Entries[1].Zone != "enp2s0" || got.Entries[1].State != "STALE" ||
		got.Entries[2].Zone != "" || got.Entries[2].MAC != got.Entries[1].MAC || got.Entries[2].State != "unknown" ||
		got.Entries[3].State != "FAILED" || got.Entries[3].MAC != "" || got.Entries[4].State != "unknown" {
		t.Fatalf("unexpected neighbors: %+v", got.Entries)
	}
	next, err := parseLANNeighbors([]byte("[]"), device, observed.Add(time.Second))
	if err != nil || next.Entries == nil || len(next.Entries) != 0 {
		t.Fatalf("missing neighbor was retained: %+v (%v)", next, err)
	}
	for _, invalid := range []string{"null", "{}", "[", `[{"dst":"192.0.2.100","state":1}]`} {
		if _, err := parseLANNeighbors([]byte(invalid), device, observed); err != ErrLANNeighborsUnavailable {
			t.Errorf("invalid input %s produced %v", invalid, err)
		}
	}
}

func TestLANNeighborSnapshotLimit(t *testing.T) {
	type record struct {
		Dst string `json:"dst"`
	}
	source := make([]record, maxLANNeighbors+2)
	for i := range source {
		source[i].Dst = fmt.Sprintf("2001:db8::%x", i+1)
	}
	data, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := parseLANNeighbors(data, &net.Interface{Name: "enp2s0", Index: 1}, time.Now())
	if err != nil || !snapshot.Truncated || len(snapshot.Entries) != maxLANNeighbors {
		t.Fatalf("snapshot limit = %d, truncated = %v, err = %v", len(snapshot.Entries), snapshot.Truncated, err)
	}
}
