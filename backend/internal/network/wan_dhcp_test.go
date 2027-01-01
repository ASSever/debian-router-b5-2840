package network

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestDHCPRestoreRunsWithJournalGroup(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	for _, prefix := range []string{dhcpRestoreTimer, dhcpRecoverTimer} {
		t.Run(prefix, func(t *testing.T) {
			var invoked []string
			m := StaticWANManager{statePath: filepath.Join(t.TempDir(), "wan-static"), executable: "/test/router-agent"}
			m.run = func(_ context.Context, command string, args ...string) (string, error) {
				switch command {
				case "/usr/bin/systemd-run":
					invoked = args
				case "/usr/bin/systemctl":
					return "active", nil
				default:
					t.Fatalf("unexpected command %s", command)
				}
				return "", nil
			}
			if err := m.scheduleDHCPRestore(context.Background(), id, prefix, "--on-active=1s"); err != nil {
				t.Fatal(err)
			}
			for _, required := range []string{
				"--unit=" + prefix + id, "--property=Group=debian-router-agent",
				"--property=UMask=0077", "--property=CapabilityBoundingSet=",
				"--property=ProtectSystem=strict", "--property=NoNewPrivileges=yes",
				"--property=ReadWritePaths=" + filepath.Dir(m.statePath),
			} {
				if !slices.Contains(invoked, required) {
					t.Errorf("missing %s", required)
				}
			}
			if len(invoked) < 4 || !slices.Equal(invoked[len(invoked)-4:], []string{"--", m.executable, "restore-dhcp-wan", id}) {
				t.Fatalf("unexpected restoration command %v", invoked)
			}
		})
	}
}

func TestEnableDHCPLinkUsesScopedNetAdmin(t *testing.T) {
	var commands [][]string
	manager := StaticWANManager{run: func(_ context.Context, command string, args ...string) (string, error) {
		commands = append(commands, append([]string{command}, args...))
		return "", nil
	}}
	if err := manager.enableDHCPLink(context.Background(), "eth0"); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 2 {
		t.Fatalf("expected up and reconfigure, got %v", commands)
	}
	up := commands[0]
	if up[0] != "/usr/bin/systemd-run" || !slices.Contains(up, "--property=CapabilityBoundingSet=CAP_NET_ADMIN") ||
		!slices.Equal(up[len(up)-4:], []string{"--", "/usr/bin/networkctl", "up", "eth0"}) {
		t.Errorf("unexpected scoped link command: %v", up)
	}
	if !slices.Equal(commands[1], []string{"/usr/bin/networkctl", "reconfigure", "eth0"}) {
		t.Errorf("unexpected reconfigure command: %v", commands[1])
	}
}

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
