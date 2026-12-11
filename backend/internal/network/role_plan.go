package network

import (
	"errors"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

var (
	ErrRoleSelection       = errors.New("invalid_role_selection")
	ErrRoleManagement      = errors.New("management_path_unavailable")
	ErrRoleDeviceChanged   = errors.New("role_device_changed")
	ErrRoleExternalProfile = errors.New("external_network_profile")
)

type RoleBinding struct {
	WAN         string `json:"wan"`
	LAN         string `json:"lan"`
	WANDeviceID string `json:"wan_device_id"`
	LANDeviceID string `json:"lan_device_id"`
}

type RolePresence struct {
	WAN        bool `json:"wan"`
	LAN        bool `json:"lan"`
	Management bool `json:"management"`
}

type RolePlan struct {
	Current   roles.Resolver `json:"current"`
	Candidate roles.Resolver `json:"candidate"`
	Binding   RoleBinding    `json:"binding"`
	Revision  uint64         `json:"revision"`
}

// PlanRoleChange only exchanges the two ports the router already manages.
// Changing or adopting management and claiming outside devices are separate operations.
func PlanRoleChange(current roles.Resolver, links []Interface, binding RoleBinding, revision uint64) (RolePlan, error) {
	if binding.WAN != current.LAN || binding.LAN != current.WAN ||
		binding.WAN == current.Management || binding.LAN == current.Management ||
		binding.WAN == binding.LAN || !roles.ValidInterfaceName(binding.WAN) || !roles.ValidInterfaceName(binding.LAN) {
		return RolePlan{}, ErrRoleSelection
	}
	management := findRoleInterface(links, current.Management)
	if !roleInterfacePresent(management) || management.Carrier == nil || !*management.Carrier {
		return RolePlan{}, ErrRoleManagement
	}
	wan := findRoleInterface(links, binding.WAN)
	lan := findRoleInterface(links, binding.LAN)
	if !matchesRoleEthernet(wan, binding.WANDeviceID) ||
		!matchesRoleEthernet(lan, binding.LANDeviceID) || binding.WANDeviceID == binding.LANDeviceID {
		return RolePlan{}, ErrRoleDeviceChanged
	}
	return RolePlan{
		Current: current, Candidate: roles.Resolver{
			WAN: binding.WAN, LAN: binding.LAN, Management: current.Management,
		},
		Binding: binding, Revision: revision,
	}, nil
}

func ObserveRolePresence(current roles.Resolver, links []Interface) RolePresence {
	return RolePresence{
		WAN:        roleInterfacePresent(findRoleInterface(links, current.WAN)),
		LAN:        roleInterfacePresent(findRoleInterface(links, current.LAN)),
		Management: roleInterfacePresent(findRoleInterface(links, current.Management)),
	}
}

func findRoleInterface(links []Interface, name string) *Interface {
	for i := range links {
		if links[i].Name == name {
			return &links[i]
		}
	}
	return nil
}

func roleInterfacePresent(link *Interface) bool {
	return link != nil && link.Hardware != nil && link.Hardware.Presence == "present"
}

func matchesRoleEthernet(link *Interface, deviceID string) bool {
	return roleInterfacePresent(link) && link.Hardware.PhysicalWAN &&
		deviceID != "" && len(deviceID) <= 128 && link.Hardware.DeviceID == deviceID
}

// rebindRoleProfile preserves every section except the one exact interface
// selector. A profile containing other selectors or repeated Match sections
// belongs to a different configuration owner.
func rebindRoleProfile(profile []byte, current, next string) ([]byte, error) {
	lines := strings.Split(string(profile), "\n")
	inMatch, seenMatch, replaced := false, false, false
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inMatch = trimmed == "[Match]"
			if inMatch && seenMatch {
				return nil, ErrRoleExternalProfile
			}
			seenMatch = seenMatch || inMatch
			continue
		}
		if !inMatch || trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if replaced || trimmed != "Name="+current {
			return nil, ErrRoleExternalProfile
		}
		lines[index] = "Name=" + next
		if strings.HasSuffix(line, "\r") {
			lines[index] += "\r"
		}
		replaced = true
	}
	if !replaced {
		return nil, ErrRoleExternalProfile
	}
	return []byte(strings.Join(lines, "\n")), nil
}
