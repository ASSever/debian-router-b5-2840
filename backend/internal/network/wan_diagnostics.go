package network

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

type WANDiagnostic struct {
	WANStatus
	Interface string     `json:"interface"`
	Address   string     `json:"address,omitempty"`
	Gateway   string     `json:"gateway,omitempty"`
	Resolver  string     `json:"resolver,omitempty"`
	Result    string     `json:"result"`
	Checks    []WANCheck `json:"checks"`
}

type WANProbeState struct {
	Interface string
	Status    ActiveNetworkStatus
}

// ReadWANProbeState is called by the agent because networkd limits access to its
// state. The probes themselves run in the unprivileged API service.
func ReadWANProbeState(ctx context.Context) (WANProbeState, error) {
	assignment := roles.Active()
	device, err := assignment.EffectiveWAN("physical")
	if err != nil {
		return WANProbeState{}, err
	}
	status, err := ReadActiveNetworkStatusWith(ctx, device, runNetworkctl)
	if err != nil {
		return WANProbeState{}, err
	}
	if status.LinkState == "carrier" || status.LinkState == "degraded-carrier" {
		vlanDevice, _ := assignment.EffectiveWAN("vlan")
		if vlan, err := net.InterfaceByName(vlanDevice); err == nil && vlan.Flags&net.FlagUp != 0 {
			device = vlan.Name
			status, err = ReadActiveNetworkStatusWith(ctx, device, runNetworkctl)
			if err != nil {
				return WANProbeState{}, err
			}
		}
	}
	return WANProbeState{Interface: device, Status: status}, nil
}

type WANCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type wanProbes struct {
	gateway func(context.Context, string, string) string
	dns     func(context.Context, string, string) bool
	tcp     func(context.Context, string) bool
	https   func(context.Context, string) bool
	public  func(context.Context, string) string
}

func diagnoseWAN(ctx context.Context, status WANStatus, gateway string, defaultRoute, public bool, probes wanProbes) WANDiagnostic {
	device := status.EffectiveDevice
	report := WANDiagnostic{WANStatus: status, Interface: device, Gateway: gateway}
	finish := func(result string, checks ...WANCheck) WANDiagnostic {
		report.Result = result
		report.Checks = append(report.Checks, checks...)
		switch result {
		case "online":
			report.Internet = "up"
		case "link_unknown", "path_unknown":
			report.Internet = "unknown"
		default:
			report.Internet = "down"
			if report.LastError == "" {
				report.LastError = result
			}
		}
		return report
	}
	switch {
	case status.Carrier == nil:
		return finish("link_unknown", WANCheck{"link", "unverified"})
	case !*status.Carrier:
		return finish("link_down", WANCheck{"link", "failed"})
	}
	report.Checks = append(report.Checks, WANCheck{"link", "ok"})
	if device == "" {
		return finish("path_unknown")
	}
	if status.Internet == "down" {
		return finish("no_address", WANCheck{"address", "failed"})
	}
	for _, raw := range status.IPv4.Addresses {
		if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Addr().Is4() && isUsableIPv4(prefix.Addr()) {
			report.Address = raw
			break
		}
	}
	if report.Address == "" {
		return finish("no_address", WANCheck{"address", "failed"})
	}
	report.Checks = append(report.Checks, WANCheck{"address", "ok"})
	if !defaultRoute {
		return finish("gateway_failed", WANCheck{"gateway", "failed"})
	}

	gatewayResult := make(chan string, 1)
	dns := make(chan string, 1)
	tcp := make(chan bool, 1)
	https := make(chan bool, 1)
	go func() {
		if gateway == "" {
			gatewayResult <- "unverified"
			return
		}
		gatewayResult <- probes.gateway(ctx, device, gateway)
	}()
	go func() {
		dnsCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		for _, server := range status.IPv4.DNS {
			if validWANIPv4(server) != "" && probes.dns(dnsCtx, device, server) {
				dns <- server
				return
			}
		}
		dns <- ""
	}()
	go func() { tcp <- probes.tcp(ctx, device) }()
	go func() { https <- probes.https(ctx, device) }()
	gatewayStatus, resolver, tcpOK, httpsOK := <-gatewayResult, <-dns, <-tcp, <-https
	report.Resolver = resolver
	checks := []WANCheck{
		{"gateway", gatewayStatus}, {"dns", wanProbeStatus(resolver != "")},
		{"tcp", wanProbeStatus(tcpOK)}, {"https", wanProbeStatus(httpsOK)},
	}
	if public {
		report.PublicIPv4 = probes.public(ctx, device)
		report.PublicIPv4Status = wanProbeStatus(report.PublicIPv4 != "")
	}
	switch {
	case !httpsOK && gatewayStatus == "failed":
		return finish("gateway_failed", checks...)
	case !httpsOK && !tcpOK:
		return finish("tcp_failed", checks...)
	case !httpsOK:
		return finish("https_failed", checks...)
	case resolver == "":
		return finish("dns_failed", checks...)
	default:
		return finish("online", checks...)
	}
}

func wanProbeStatus(ok bool) string {
	if ok {
		return "ok"
	}
	return "failed"
}
