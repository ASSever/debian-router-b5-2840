package network

import (
	"testing"
	"time"
)

func TestParseLANDHCPLeases(t *testing.T) {
	now := time.Unix(1700000000, 0)
	data := []byte("1700001200 02:00:00:00:00:01 192.0.2.100 test-host 01:02:AB\n" +
		"0 02:00:00:00:00:02 192.0.2.200 * *\n" +
		"1700000000 02:00:00:00:00:03 192.0.2.210 expired *\n" +
		"1700001200 02:00:00:00:00:01 192.0.2.101 bad<name *\n" +
		"1700001200 unexpected incomplete\n" +
		"1700001200 02:00:00:00:00:01 192.0.2.102 partial *")
	entries, skipped := parseLANDHCPLeases(data, now)
	if len(entries) != 2 || skipped != 3 {
		t.Fatalf("got %d entries and %d skipped rows", len(entries), skipped)
	}
	first := entries[0]
	if first.Address != "192.0.2.100" || first.MAC != "02:00:00:00:00:01" ||
		first.Hostname != "test-host" || first.ClientID != "01:02:ab" || first.ExpiresAt == nil || *first.ExpiresAt != 1700001200 {
		t.Fatalf("unexpected finite lease: %+v", first)
	}
	if second := entries[1]; second.ExpiresAt != nil || second.Hostname != "" || second.ClientID != "" {
		t.Fatalf("unexpected unlimited lease: %+v", second)
	}
	entries, _ = parseLANDHCPLeases([]byte("1700001300 02:00:00:00:00:01 192.0.2.103 test-host 01:02:ab\n"), now)
	if len(entries) != 1 || entries[0].Address != "192.0.2.103" {
		t.Fatalf("lease snapshot did not follow address change: %+v", entries)
	}
}
