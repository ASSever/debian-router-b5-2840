package network

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func profileFixture(lan LANConfig, line *wanLineProfile) map[string][]byte {
	files := map[string][]byte{
		ProfileDirectory + lanBase:   renderLANNetwork(lan),
		ProfileDirectory + wanBase:   renderBaseDHCP(roles.Active().WAN),
		ProfileDirectory + hostsFile: {},
	}
	for name, data := range bridgeFiles(lan.Bridge) {
		files[ProfileDirectory+name] = data
	}
	if line != nil {
		parent, child, netdev := renderWANLine(*line)
		files[ProfileDirectory+wanLineFile] = parent
		if child != nil {
			files[ProfileDirectory+wanVLANFiles+".network"] = child
			files[ProfileDirectory+wanVLANFiles+".netdev"] = netdev
		}
	}
	return files
}

func TestNetworkBackupGeneratedProfiles(t *testing.T) {
	bridge := testLANVLAN()
	bridge.Bridge.VLAN = nil
	plain := wanLineProfile{Baseline: wanLinkSettings{MAC: "02:11:22:33:44:55", MTU: 1500}, Config: WANLineConfig{MTU: 1450}}
	tagged := plain
	tagged.Config.VLANID = 53
	for _, tt := range []struct {
		name string
		lan  LANConfig
		line *wanLineProfile
		want int
	}{
		{"simple", defaultLAN, nil, 3}, {"bridge", bridge, nil, 6}, {"two-vlans", testLANVLAN(), nil, 10},
		{"untagged", defaultLAN, &plain, 4}, {"tagged", defaultLAN, &tagged, 6}, {"both", testLANVLAN(), &tagged, 13},
	} {
		t.Run(tt.name, func(t *testing.T) {
			files := profileFixture(tt.lan, tt.line)
			if len(files) != tt.want {
				t.Fatal(len(files))
			}
			for _, live := range []bool{true, false, false} {
				if err := ValidateProfileSet(files, live); err != nil {
					t.Fatal(err)
				}
			}
			for key, body := range files {
				if !ProfileName(key[len(ProfileDirectory):]) {
					t.Fatal("not recognized", key)
				}
				changed := maps.Clone(files)
				changed[key] = bytes.Join([][]byte{body, []byte("# foreign\n")}, nil)
				if ValidateProfileSet(changed, false) == nil {
					t.Error("foreign bytes", key)
				}
				if key == ProfileDirectory+hostsFile || key == ProfileDirectory+lanBase && tt.lan.Bridge == nil ||
					key == ProfileDirectory+wanBase && tt.line == nil || key == ProfileDirectory+wanLineFile && tt.line.Config.VLANID == 0 {
					continue
				}
				delete(changed, key)
				if ValidateProfileSet(changed, false) == nil {
					t.Error("incomplete", key)
				}
			}
		})
	}
}

func TestNetworkBackupDependencies(t *testing.T) {
	lan := testLANVLAN()
	line := wanLineProfile{Baseline: wanLinkSettings{MAC: "02:11:22:33:44:55", MTU: 1500}, Config: WANLineConfig{VLANID: 53}}
	files := profileFixture(lan, &line)
	files["var/lib/debian-router-agent/routing.json"] = []byte(`{"ipv6_auto":true}`)
	uplink := ProfileDirectory + wanVLANFiles + ".network"
	files[uplink+ipv6Suffix] = renderAutoWANProfile(files[uplink])
	state := ipv6Runtime{WAN: roles.WANVLAN, DefaultRoute: true}
	for i, s := range []ipv6Segment{{Prefix: "2001:db8:20::/64"}, {VID: 10, ID: 1, Prefix: "2001:db8:21::/64", Old: "2001:db8:41::/64"}, {VID: 20, ID: 2, Local: "fd00:22::/64"}} {
		path := lanBase
		if i > 0 {
			path = "19-" + vlanDevice(s.VID) + ".network"
		}
		files[ProfileDirectory+path+ipv6Suffix] = segmentProfile(&state, s, false)
	}
	if err := ValidateProfileSet(files, true); err != nil {
		t.Fatal(err)
	}
	for name := range files {
		if !bytes.HasSuffix([]byte(name), []byte(ipv6Suffix)) {
			continue
		}
		changed := maps.Clone(files)
		delete(changed, name)
		if ValidateProfileSet(changed, false) == nil {
			t.Fatal("missing", name)
		}
		changed[name] = []byte(ipv6Marker + "[Network]\nDHCP=yes\n")
		if ValidateProfileSet(changed, false) == nil {
			t.Fatal("forged", name)
		}
	}
}

func TestNetworkBackupSourceRoles(t *testing.T) {
	other := roles.Resolver{WAN: "left0", LAN: "right0", Management: "admin0"}
	ref, _ := json.Marshal(other)
	files := map[string][]byte{"reference/roles.json": ref,
		ProfileDirectory + wanBase: renderBaseDHCP(other.WAN), ProfileDirectory + lanBase: renderLANFor(defaultLAN, other.LAN)}
	if ValidateProfileSet(files, false) != nil || ValidateProfileSet(files, true) == nil {
		t.Fatal("source and local roles confused")
	}
	files[ProfileDirectory+wanBase] = append(renderBaseDHCP(other.WAN), []byte("# private marker\n")...)
	if ValidateProfileSet(files, false) == nil {
		t.Fatal("unexpected comment")
	}
}

func TestNetworkBackupLiveSelection(t *testing.T) {
	files := profileFixture(defaultLAN, nil)
	selected := map[string]networkctlStatus{
		roles.Active().WAN: {NetworkFile: "/" + ProfileDirectory + wanBase},
		roles.Active().LAN: {NetworkFile: "/" + ProfileDirectory + lanBase},
	}
	check := func() error {
		return checkProfileSelection(t.Context(), files, func(_ context.Context, name string) (networkctlStatus, error) { return selected[name], nil })
	}
	if check() != nil {
		t.Fatal("correct pair")
	}
	selected[roles.Active().WAN] = networkctlStatus{NetworkFile: "/etc/systemd/network/00-external.network"}
	if check() == nil {
		t.Fatal("overridden base")
	}
	selected[roles.Active().WAN] = networkctlStatus{NetworkFile: "/" + ProfileDirectory + wanBase, NetworkFileDropins: []string{"/run/systemd/network/10-wan.network.d/other.conf"}}
	if check() == nil {
		t.Fatal("foreign drop-in")
	}
}
