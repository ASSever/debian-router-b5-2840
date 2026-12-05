package desiredstate

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func TestInspectLegacy(t *testing.T) {
	root := t.TempDir()
	put := func(path string, value []byte) {
		t.Helper()
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, value, 0600); err != nil {
			t.Fatal(err)
		}
	}
	physical := []byte("[Match]\nName=enp1s0\n\n[Network]\nDHCP=ipv4\nCustom=unrecognized\n")
	put(wanProfile, physical)
	put(lanProfile, []byte("[Match]\nName=enp2s0\n"))
	put(proxySource, []byte("fixture-secret-marker"))
	for i := 0; i < 2; i++ {
		report, err := InspectLegacy(root)
		if err != nil || report.Document.WAN.Mode != WANUnknown || len(report.Conflicts) != 2 || report.Document.Proxy != ProxySubscription {
			t.Fatalf("unknown profile: %+v %v", report, err)
		}
		data, err := json.Marshal(report)
		if err != nil || bytes.Contains(data, []byte("fixture-secret-marker")) {
			t.Fatal("secret value appeared in report")
		}
	}
	got, err := os.ReadFile(filepath.Join(root, wanProfile))
	if err != nil || !bytes.Equal(got, physical) {
		t.Fatal("inspector changed input")
	}

	for _, tc := range []struct {
		mode    WANMode
		profile []byte
	}{
		{WANDHCP, []byte("[Match]\nName=enp1s0\n\n[Network]\nDHCP=ipv4\n")},
		{WANPPPoE, []byte("[Match]\nName=enp1s0\n\n[Network]\nDHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\n")},
	} {
		put(wanProfile, tc.profile)
		put(pppoeOptions, []byte("fixture-pppoe-secret"))
		report, err := InspectLegacy(root)
		if err != nil || report.Document.WAN.Mode != tc.mode || report.Document.Validate() != nil {
			t.Fatalf("mode %q: %+v %v", tc.mode, report, err)
		}
	}
	static, err := network.RenderStaticWAN(network.StaticWANConfig{
		Address: "192.0.2.2/24", Gateway: "192.0.2.1", DNS: []string{"192.0.2.3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	put(wanProfile, static)
	report, err := InspectLegacy(root)
	if err != nil || report.Document.WAN.Mode != WANStatic || report.Document.WAN.Static.Address != "192.0.2.2/24" {
		t.Fatalf("static import: %+v %v", report, err)
	}
	put("run/systemd/network/10-wan.network.d/override.conf", nil)
	report, err = InspectLegacy(root)
	if err != nil || report.Document.WAN.Mode != WANUnknown || report.Conflicts[0].Reason != "additional_networkd_profile" {
		t.Fatalf("drop-in detection: %+v %v", report, err)
	}
}
