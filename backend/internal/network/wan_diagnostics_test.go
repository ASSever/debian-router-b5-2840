package network

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestDiagnoseWANSeparatesFailures(t *testing.T) {
	up, down := true, false
	for _, test := range []struct {
		name, address, gateway, neighbour string
		carrier                           *bool
		device                            string
		route, dns, tcp, https, lookup    bool
		want, internet                    string
	}{
		{name: "link down", carrier: &down, want: "link_down", internet: "down"},
		{name: "unknown carrier", want: "link_unknown", internet: "unknown"},
		{name: "no owned path", carrier: &up, want: "path_unknown", internet: "unknown"},
		{name: "no address", carrier: &up, device: "enp1s0", want: "no_address", internet: "down"},
		{name: "no route", carrier: &up, device: "enp1s0", address: "100.72.0.2/24", want: "gateway_failed", internet: "down"},
		{"gateway failed", "100.72.0.2/24", "100.72.0.1", "failed", &up, "enp1s0", true, false, false, false, false, "gateway_failed", "down"},
		{"TCP failed", "100.72.0.2/24", "100.72.0.1", "ok", &up, "enp1s0", true, true, false, false, false, "tcp_failed", "down"},
		{"HTTPS failed", "100.72.0.2/24", "100.72.0.1", "ok", &up, "router-wan-vlan", true, true, true, false, false, "https_failed", "down"},
		{"DNS failed", "100.72.0.2/24", "100.72.0.1", "ok", &up, "enp1s0", true, false, true, true, false, "dns_failed", "down"},
		{"Point-to-point", "100.72.0.2/32", "", "", &up, "ppp0", true, true, true, true, false, "online", "up"},
		{"Opt-in", "100.72.0.2/24", "100.72.0.1", "unverified", &up, "enp1s0", true, true, true, true, true, "online", "up"},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := WANStatus{
				Carrier: test.carrier, EffectiveDevice: test.device, PhysicalDevice: "enp1s0",
				IPv4:      wanIPProfile{Addresses: []string{test.address}, DNS: []string{"100.72.0.1"}},
				IPv4Scope: wanIPv4Scope([]string{test.address}), PublicIPv4Status: "unknown",
			}
			checkDevice := func(actual string) {
				if actual != test.device {
					t.Errorf("probe used %q, want %q", actual, test.device)
				}
			}
			calls := 0
			got := diagnoseWAN(context.Background(), state, test.gateway, test.route, test.lookup, wanProbes{
				gateway: func(_ context.Context, device, _ string) string { checkDevice(device); return test.neighbour },
				dns:     func(_ context.Context, device, _ string) bool { checkDevice(device); return test.dns },
				tcp:     func(_ context.Context, device string) bool { checkDevice(device); return test.tcp },
				https:   func(_ context.Context, device string) bool { checkDevice(device); return test.https },
				public:  func(_ context.Context, device string) string { checkDevice(device); calls++; return "93.184.215.14" },
			})
			if got.Result != test.want || got.Internet != test.internet {
				t.Fatalf("result %q / %q, want %q / %q", got.Result, got.Internet, test.want, test.internet)
			}
			if test.lookup {
				if calls != 1 || got.PublicIPv4 != "93.184.215.14" || got.PublicIPv4Status != "ok" {
					t.Fatalf("expected one explicit lookup, got %+v and %d calls", got, calls)
				}
			} else if calls != 0 || got.PublicIPv4 != "" || got.PublicIPv4Status != "unknown" {
				t.Fatalf("public IPv4 must remain unknown until requested: %+v", got)
			}
			if test.address != "" && got.IPv4Scope != "cgnat" {
				t.Fatalf("CGNAT classification: %q", got.IPv4Scope)
			}
		})
	}
}

func TestWANIPv4Scope(t *testing.T) {
	for _, test := range []struct {
		addresses []string
		want      string
	}{
		{nil, "unknown"},
		{[]string{"192.168.10.1/24"}, "private"},
		{[]string{"100.64.0.1/32", "100.127.255.254/32"}, "cgnat"},
		{[]string{"100.128.0.1/32"}, "public"},
		{[]string{"192.0.2.1/24"}, "special"},
		{[]string{"198.18.0.1/24", "10.0.0.1/24"}, "mixed"},
	} {
		if got := wanIPv4Scope(test.addresses); got != test.want {
			t.Errorf("%v classified as %q, want %q", test.addresses, got, test.want)
		}
	}
}

func TestReleasedDHCPDoesNotProbeOldAddress(t *testing.T) {
	carrier := true
	status := WANStatus{
		Carrier: &carrier, EffectiveDevice: "enp1s0", Internet: "down", State: "released",
		IPv4: wanIPProfile{Addresses: []string{"100.76.10.100/24"}},
	}
	if report := diagnoseWAN(context.Background(), status, "100.76.10.1", true, true, wanProbes{}); report.Internet != "down" {
		t.Fatalf("released DHCP unexpectedly came online: %+v", report)
	}
}

func TestWANProfileRecognizesAdministrativelyDownPort(t *testing.T) {
	input := wanProfileInput{protocol: "dhcp", physical: networkctlStatus{CarrierState: "off"}}
	got := observeWANProfile("enp1s0", input)
	if got.State != "link_down" || got.PhysicalCarrier == nil || *got.PhysicalCarrier {
		t.Fatalf("administratively down WAN was not detected: %+v", got)
	}
}

func TestPPPoEJournalSession(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	stamp := now.Add(-45 * time.Second).UnixMicro()
	status := WANStatus{
		ObservedAt: now, State: "connected",
		IPv4: wanIPProfile{Addresses: []string{"100.72.0.2/32"}},
	}
	journal := fmt.Sprintf(`{"MESSAGE":"CHAP authentication failed for synthetic-user"}
{"MESSAGE":"Connection terminated."}
{"MESSAGE":"local  IP address 100.72.0.2","__REALTIME_TIMESTAMP":"%d"}
{"MESSAGE":"remote IP address 100.72.0.1"}
{"MESSAGE":"primary   DNS address 192.0.2.53"}
{"MESSAGE":"secondary DNS address 192.0.2.54"}`, stamp)
	observePPPoEJournal(&status, journal)
	if status.SessionSeconds == nil || *status.SessionSeconds != 45 || status.LastError != "" ||
		len(status.IPv4.Gateways) != 1 || status.IPv4.Gateways[0] != "100.72.0.1" || len(status.IPv4.DNS) != 2 {
		t.Fatalf("unexpected PPPoE observation: %+v", status)
	}
	status = WANStatus{ObservedAt: now, State: "waiting"}
	observePPPoEJournal(&status, journal+`
{"MESSAGE":"Connection terminated."}`)
	if status.SessionSeconds != nil || len(status.IPv4.DNS) != 0 || status.LastError != "pppoe_auth_failed" {
		t.Fatalf("disconnected session data was reused: %+v", status)
	}
}
