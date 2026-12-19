package network

import (
	"os"
	"path/filepath"
	"strings"
)

// ExternalAPPort describes only the router end. No discovery or writes to the AP.
type ExternalAPPort struct {
	LANVLANPort
	Forwarding bool `json:"forwarding"`
	Ready      bool `json:"ready"`
}

func portForwarding(name string, bridged bool) bool {
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join(bridgeLink(name), path))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	if read("carrier") != "1" {
		return false
	}
	if bridged {
		// BR_STATE_FORWARDING, including the wait for STP convergence.
		return read("brport/state") == "3"
	}
	_, err := os.Lstat(filepath.Join(bridgeLink(name), "master"))
	return os.IsNotExist(err)
}

func externalAPPorts(lan LANStatus, forwarding func(string, bool) bool) []ExternalAPPort {
	if !lan.Managed {
		return nil
	}
	b := lan.Config.Bridge
	ports := []LANVLANPort{{Name: lan.Interface}}
	if b != nil {
		if b.VLAN != nil {
			if validateLANVLAN(lan.Config) != nil {
				return nil
			}
			ports = b.VLAN.Ports
		} else {
			ports = nil
			for _, name := range b.Members {
				ports = append(ports, LANVLANPort{Name: name})
			}
		}
	}
	stable := lan.Ready && lan.Pending == nil && (lan.Transition == nil || lan.Transition.Stage == confirmed || lan.Transition.Stage == rolledBack)
	result := make([]ExternalAPPort, 0, len(ports))
	for _, port := range ports {
		up := forwarding(port.Name, b != nil)
		// Untagged traffic belongs to the main LAN only without filtering or on VID 1.
		usesMain := vlanPlan(b) == nil || port.PVID == lanVLANNative
		ready := stable && up && (!usesMain || !lan.Config.DHCPDisabled()) && (vlanPlan(b) == nil || lan.VLANReady)
		result = append(result, ExternalAPPort{port, up, ready})
	}
	return result
}
