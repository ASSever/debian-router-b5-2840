package network

import "testing"

func TestExternalAPPorts(t *testing.T) {
	up := func(name string, bridged bool) bool { return true }
	lan := LANStatus{Managed: true, Ready: true, Config: testLANVLAN(), VLANReady: true}
	ports := externalAPPorts(lan, up)
	if len(ports) != 2 || !ports[0].Ready || ports[0].PVID != 1 || len(ports[0].Tagged) != 2 || ports[1].PVID != 20 || len(ports[1].Tagged) != 0 || !ports[1].Ready {
		t.Fatal(ports)
	}
	down := func(name string, bridged bool) bool { return bridged && name == "enp3s0" }
	if p := externalAPPorts(lan, down); p[0].Ready || !p[1].Ready {
		t.Fatal(p)
	}
	lan.VLANReady = false
	if externalAPPorts(lan, up)[0].Ready {
		t.Fatal("unverified VLAN")
	}
	lan.VLANReady = true
	lan.Pending = &StaticWANTransaction{}
	if externalAPPorts(lan, up)[1].Ready {
		t.Fatal("pending")
	}
	lan.Pending = nil
	lan.Transition = &NetworkTransaction{Stage: failed}
	if externalAPPorts(lan, up)[0].Ready {
		t.Fatal("failed transaction")
	}
	lan.Transition = nil
	disabled := false
	lan.Config.DHCP = &LANDHCPSettings{Enabled: &disabled}
	if p := externalAPPorts(lan, up); p[0].Ready || !p[1].Ready {
		t.Fatal(p)
	}
	lan.Config.Bridge.VLAN.Ports[0].Tagged = []int{10, 1, 20}
	if externalAPPorts(lan, up) != nil {
		t.Fatal("invalid trunk")
	}
	lan.Config = defaultLAN
	lan.Interface = "enp2s0"
	if p := externalAPPorts(lan, up); len(p) != 1 || !p[0].Ready || p[0].Name != lan.Interface || p[0].PVID != 0 {
		t.Fatal(p)
	}
	lan.Managed = false
	if externalAPPorts(lan, up) != nil {
		t.Fatal("unmanaged")
	}
}
