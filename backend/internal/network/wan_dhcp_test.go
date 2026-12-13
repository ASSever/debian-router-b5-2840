package network

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWANDHCPActionRequiresKnownOperationAndExplicitRelease(t *testing.T) {
	revision := uint64(0)
	for _, tt := range []struct {
		op        string
		action    WANDHCPAction
		wantError bool
	}{
		{"select", WANDHCPAction{Revision: &revision}, false},
		{"renew", WANDHCPAction{Revision: &revision}, false},
		{"release", WANDHCPAction{Revision: &revision, Confirmed: true}, false},
		{"release", WANDHCPAction{Revision: &revision}, true},
		{"release", WANDHCPAction{Confirmed: true}, true},
		{"select", WANDHCPAction{Revision: &revision, Confirmed: true}, true},
		{"reboot", WANDHCPAction{Revision: &revision}, true},
	} {
		if err := ValidateWANDHCPAction(tt.op, tt.action); errors.Is(err, ErrDHCPWANAction) != tt.wantError {
			t.Errorf("%s %+v: unexpected validation error %v", tt.op, tt.action, err)
		}
	}
}

func TestDHCPDisconnectBlocksOtherNetworkTransactions(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "wan-static")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	j, err := beginTransactionJournal(state, "0123456789abcdef0123456789abcdef", dhcpReleaseKind, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := j.set(state, pending); err != nil {
		t.Fatal(err)
	}
	manager := StaticWANManager{statePath: state, now: func() time.Time { return now }}
	status, err := manager.TransactionStatus()
	if err != nil || status.Transaction == nil || status.Transaction.Kind != dhcpReleaseKind || status.CanConfirm {
		t.Fatalf("unexpected DHCP transaction projection: %+v, %v", status, err)
	}
	if err := requireStableNetwork(state); !errors.Is(err, ErrStaticWANPending) {
		t.Fatalf("a pending DHCP disconnect must block the next change: %v", err)
	}
	if err := j.set(state, rolledBack); err != nil {
		t.Fatal(err)
	}
	if err := requireStableNetwork(state); err != nil {
		t.Fatalf("restoration must release the transaction guard: %v", err)
	}
}

func TestWANLeaseMetadataOnlyUsesObservedDHCPv4Fields(t *testing.T) {
	var status networkctlStatus
	if err := json.Unmarshal([]byte(`{
		"DHCPv4Client":{"Lease":{"LeaseTimestampUSec":1000000,"Timeout1USec":2000000}},
		"Addresses":[
			{"Family":2,"ConfigSource":"static","ConfigProvider":[192,0,2,11],"ValidLifetimeUSec":60000000},
			{"Family":2,"ConfigSource":"DHCPv4","ConfigProvider":[192,0,2,12],"ValidLifetimeUSec":42000001}
		]
	}`), &status); err != nil {
		t.Fatal(err)
	}
	got := wanLeaseDetails(status, 2_000_000)
	if got == nil || got.Server != "192.0.2.12" || got.RemainingSeconds == nil || *got.RemainingSeconds != 41 {
		t.Fatalf("unexpected lease metadata: %+v", got)
	}
	status.Addresses[1].ValidLifetimeUSec = ^uint64(0)
	if got := wanLeaseDetails(status, 2_000_000); got == nil || got.RemainingSeconds != nil {
		t.Fatalf("an infinite lifetime must be omitted: %+v", got)
	}
	status.DHCPv4Client = nil
	if got := wanLeaseDetails(status, 2_000_000); got != nil {
		t.Fatalf("missing lease must be omitted: %+v", got)
	}
}
