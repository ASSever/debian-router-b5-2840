package network

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// InterfaceHardware describes observed hardware without assigning network roles.
type InterfaceHardware struct {
	Presence     string `json:"presence"`
	Kind         string `json:"kind"`
	IfIndex      int    `json:"ifindex,omitempty"`
	DeviceID     string `json:"device_id,omitempty"`
	PermanentMAC string `json:"permanent_mac,omitempty"`
	Path         string `json:"path,omitempty"`
	Driver       string `json:"driver,omitempty"`
	Duplex       string `json:"duplex,omitempty"`
	PhysicalPort string `json:"physical_port,omitempty"`
	PhysicalWAN  bool   `json:"physical_wan_eligible"`
}

type linkDetails struct {
	Index int    `json:"ifindex"`
	Name  string `json:"ifname"`
	MAC   string `json:"permaddr"`
	Info  struct {
		Kind string `json:"info_kind"`
	} `json:"linkinfo"`
}

// ReadHardwareInterfaces augments sysfs with the read-only iproute2 link dump.
func ReadHardwareInterfaces() ([]Interface, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var details []linkDetails
	if output, err := exec.CommandContext(ctx, "/usr/sbin/ip", "-j", "-d", "link", "show").Output(); err == nil {
		if json.Unmarshal(output, &details) != nil {
			details = nil
		}
	}
	return readHardwareInterfacesFrom(sysfsInterfacesDirectory, "/run/udev/data", details)
}

func readHardwareInterfacesFrom(root, udevRoot string, details []linkDetails) ([]Interface, error) {
	interfaces, err := ReadInterfacesFrom(root)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]linkDetails, len(details))
	for _, link := range details {
		byName[link.Name] = link
	}
	counts := make(map[string]int)
	for index := range interfaces {
		link := &interfaces[index]
		link.Hardware = readHardware(filepath.Join(root, link.Name), udevRoot, byName[link.Name])
		if link.Hardware.Presence == "missing" {
			link.OperationalState, link.Carrier, link.SpeedMbps = "unknown", nil, nil
		}
		counts[link.Hardware.DeviceID]++
	}
	for index := range interfaces {
		hardware := interfaces[index].Hardware
		if counts[hardware.DeviceID] > 1 {
			hardware.DeviceID = ""
		}
	}
	return interfaces, nil
}

func readHardware(path, udevRoot string, detail linkDetails) *InterfaceHardware {
	hardware := &InterfaceHardware{Presence: "unknown", Kind: "unknown"}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			hardware.Presence = "missing"
		}
		return hardware
	}
	hardware.IfIndex, _ = strconv.Atoi(strings.TrimSpace(readFile(filepath.Join(path, "ifindex"))))
	if hardware.IfIndex <= 0 {
		hardware.IfIndex = 0
		return hardware
	}
	hardware.Presence = "present"
	if hardware.IfIndex != detail.Index {
		detail = linkDetails{}
	}
	properties := readFile(filepath.Join(udevRoot, fmt.Sprintf("n%d", hardware.IfIndex)))
	deviceType := inventoryProperty(readFile(filepath.Join(path, "uevent")), "DEVTYPE")
	device, _ := filepath.EvalSymlinks(filepath.Join(path, "device"))
	hardware.Kind = hardwareKind(path, device, deviceType, detail.Info.Kind)
	if hardware.Kind == "ethernet" || hardware.Kind == "wifi" {
		devicePath := ""
		if strings.HasPrefix(device, "/sys/devices/") {
			devicePath = strings.TrimPrefix(device, "/sys/devices/")
		}
		hardware.Path = inventoryProperty(properties, "E:ID_PATH")
		if hardware.Path == "" {
			hardware.Path = devicePath
		}
		hardware.Driver = inventoryProperty(properties, "E:ID_NET_DRIVER")
		if driver, err := os.Readlink(filepath.Join(path, "device", "driver")); hardware.Driver == "" && err == nil {
			hardware.Driver = filepath.Base(driver)
		}
		hardware.PhysicalPort = strings.TrimSpace(readFile(filepath.Join(path, "phys_port_name")))
		port := strings.TrimSpace(readFile(filepath.Join(path, "dev_port")))
		if port == "" {
			port = "0"
		}
		if devicePath == "" {
			devicePath = hardware.Path
		}
		if devicePath != "" {
			digest := sha256.Sum256([]byte(devicePath + "\x00" + hardware.PhysicalPort + "\x00" + port))
			hardware.DeviceID = fmt.Sprintf("port-%x", digest[:16])
		}
		hardware.PhysicalWAN = hardware.Kind == "ethernet"
		address := detail.MAC
		if address == "" && strings.TrimSpace(readFile(filepath.Join(path, "addr_assign_type"))) == "0" {
			address = strings.TrimSpace(readFile(filepath.Join(path, "address")))
		}
		if mac, err := net.ParseMAC(address); err == nil && len(mac) == 6 && mac.String() != "00:00:00:00:00:00" {
			hardware.PermanentMAC = mac.String()
		}
	}
	if duplex := strings.TrimSpace(readFile(filepath.Join(path, "duplex"))); duplex == "full" || duplex == "half" {
		hardware.Duplex = duplex
	}
	return hardware
}

func inventoryProperty(contents, name string) string {
	for _, line := range strings.Split(contents, "\n") {
		if value, ok := strings.CutPrefix(line, name+"="); ok {
			return value
		}
	}
	return ""
}

func hardwareKind(path, device, deviceType, linkKind string) string {
	if _, err := os.Stat(filepath.Join(path, "phy80211")); err == nil || deviceType == "wlan" {
		return "wifi"
	}
	switch linkKind {
	case "bridge", "vlan":
		return linkKind
	case "tun", "tap", "wireguard", "gre", "gretap", "ip6gre", "ip6gretap", "erspan", "ip6erspan", "sit", "ipip", "ip6tnl", "vti", "vti6", "vxlan", "geneve", "bareudp", "xfrm", "ppp":
		return "tunnel"
	case "":
	default:
		return "virtual"
	}
	if _, err := os.Stat(filepath.Join(path, "bridge")); err == nil {
		return "bridge"
	}
	if deviceType == "vlan" {
		return "vlan"
	}
	if _, err := os.Stat(filepath.Join(path, "device", "physfn")); err == nil {
		return "virtual"
	}
	hardwareType := strings.TrimSpace(readFile(filepath.Join(path, "type")))
	if device != "" && hardwareType == "1" {
		return "ethernet"
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil && strings.HasPrefix(resolved, "/sys/devices/virtual/net/") {
		return "virtual"
	}
	return "unknown"
}
