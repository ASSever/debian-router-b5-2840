package privilegedagent

import (
	"fmt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"testing"
)

func TestNetworkPoolRequiresSameDependencies(t *testing.T) {
	profile := func(end int) []byte {
		return fmt.Appendf(nil, `# router-lan {"address":"192.0.2.1/24","pool_start":"192.0.2.100","pool_end":"192.0.2.%d"}
[Match]
Name=%s

[Link]
RequiredForOnline=no

[Network]
Address=192.0.2.1/24
DHCP=no
ConfigureWithoutCarrier=yes
LinkLocalAddressing=no
IPv6AcceptRA=no
`, end, roles.Active().LAN)
	}
	live := []BackupConfig{{RestoreLAN, profile(110)}, {"etc/systemd/network/10-wan.network", []byte("existing")}, {restoreState + "/firewall.json", []byte("{}")}, {restoreState + "/lan-dns-settings.json", []byte("{}")}}
	desired := append([]BackupConfig(nil), live...)
	desired[0].Data = profile(130)
	if n, ok := CheckPool(live, desired); n != 1 || !ok {
		t.Fatal("compatible range not selectable")
	}
	for i := range desired {
		invalid := append([]BackupConfig(nil), desired...)
		invalid[i].Data = []byte("changed")
		if _, ok := CheckPool(live, invalid); ok {
			t.Fatal("accepted incompatible dependency", i)
		}
	}
	if _, ok := CheckPool(live, desired[:3]); ok {
		t.Fatal("missing DNS dependency")
	}
	desired[0].Data = profile(80)
	if _, ok := CheckPool(live, desired); ok {
		t.Fatal("invalid range")
	}
}
