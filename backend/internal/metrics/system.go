package metrics

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/hostmetrics"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

type Link struct {
	index          int
	changes        *uint64
	Duplex         string  `json:"duplex,omitempty"`
	RXErrors       *uint64 `json:"rx_errors"`
	TXErrors       *uint64 `json:"tx_errors"`
	RXDrops        *uint64 `json:"rx_dropped"`
	TXDrops        *uint64 `json:"tx_dropped"`
	CarrierSeconds *uint64 `json:"carrier_seconds"`
	network.Interface
	Addresses []string `json:"addresses"`
}

type System struct {
	CPU         *float64                       `json:"cpu_percent"`
	Temperature *float64                       `json:"temperature_c"`
	Memory      *hostmetrics.Space             `json:"memory"`
	Disk        *hostmetrics.Space             `json:"disk"`
	Uptime      *float64                       `json:"uptime_seconds"`
	WAN         *Link                          `json:"wan"`
	LAN         *Link                          `json:"lan"`
	WANGateway  *string                        `json:"wan_gateway"`
	WANDNS      []string                       `json:"wan_dns"`
	Firewall    *bool                          `json:"firewall_enabled"`
	Services    []privilegedagent.ServiceState `json:"services"`
}

type cpuCounters struct {
	total uint64
	idle  uint64
}

func cpuSnapshot() *cpuCounters {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil
	}
	first, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(first)
	if len(fields) < 9 || fields[0] != "cpu" {
		return nil
	}
	var read cpuCounters
	for i, field := range fields[1:9] {
		value, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return nil
		}
		read.total += value
		if i == 3 || i == 4 {
			read.idle += value
		}
	}
	return &read
}

func cpuUsage(previous, current *cpuCounters) *float64 {
	if previous == nil || current == nil || current.total <= previous.total || current.idle < previous.idle {
		return nil
	}
	total, idle := current.total-previous.total, current.idle-previous.idle
	if idle > total {
		return nil
	}
	value := 100 * float64(total-idle) / float64(total)
	return &value
}

func activeLink(link network.Interface) *Link {
	device, err := net.InterfaceByName(link.Name)
	if err != nil {
		return nil
	}
	addresses, err := device.Addrs()
	if err != nil {
		return nil
	}
	info := Link{Interface: link, Addresses: make([]string, 0, len(addresses))}
	info.index = device.Index
	linkCounters("/sys/class/net/"+device.Name, &info)
	for _, address := range addresses {
		info.Addresses = append(info.Addresses, address.String())
	}
	return &info
}

func readSystem(ctx context.Context, dir, socket string, previous *cpuCounters) (System, *cpuCounters) {
	current := cpuSnapshot()
	system := System{
		CPU: cpuUsage(previous, current), Temperature: hostmetrics.CPUTemperature(), Memory: hostmetrics.Memory(), Disk: diskSpace(dir),
		Uptime: hostmetrics.UptimeSeconds(), Services: privilegedagent.UnavailableServiceStates(),
	}
	links, _ := network.ReadInterfaces()
	for _, link := range links {
		switch link.Name {
		case roles.Active().WAN:
			system.WAN = activeLink(link)
		case roles.Active().LAN:
			system.LAN = activeLink(link)
		}
	}
	if response, err := privilegedagent.SendRequest(ctx, socket, "service-status"); err == nil && response.ServiceStates != nil {
		system.Services = *response.ServiceStates
	}
	if ctx.Err() == nil {
		if response, err := privilegedagent.SendRequest(ctx, socket, "wan-probe-state"); err == nil && response.WANProbeState != nil {
			state := response.WANProbeState.Status
			system.WANGateway = &state.Gateway
			system.WANDNS = state.DNS
		}
	}
	if ctx.Err() == nil {
		if response, err := privilegedagent.SendRequest(ctx, socket, "firewall-status"); err == nil && response.Firewall != nil {
			system.Firewall = &response.Firewall.Enabled
		}
	}
	return system, current
}
