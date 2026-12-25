package network

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"
)

// RunWANDiagnostic binds the probes to the effective WAN selected by the agent.
func RunWANDiagnostic(ctx context.Context, status WANStatus, public bool) (WANDiagnostic, error) {
	device := status.EffectiveDevice
	var (
		gateway  string
		hasRoute bool
		err      error
	)
	if device != "" && status.Internet != "down" && status.Carrier != nil && *status.Carrier && len(status.IPv4.Addresses) != 0 {
		gateway, hasRoute, err = diagnosticGateway(ctx, device)
		if err != nil {
			return WANDiagnostic{}, err
		}
		if gateway == "" && hasRoute && status.Protocol == "pppoe" && len(status.IPv4.Gateways) == 1 {
			gateway = validWANIPv4(status.IPv4.Gateways[0])
		}
	}
	probes := wanProbes{probeGateway, probeWANResolver, probeWANTCP, probeWANHTTPS, observePublicWANIPv4}
	return diagnoseWAN(ctx, status, gateway, hasRoute, public, probes), nil
}

func diagnosticGateway(ctx context.Context, device string) (string, bool, error) {
	// Match the output-interface constraint used by SO_BINDTODEVICE. The
	// kernel resolves the route through its policy rules and all their tables.
	output, err := exec.CommandContext(ctx, ipBinary,
		"-4", "-json", "route", "get", wanProbeAddress, "oif", device).Output()
	if err != nil {
		var unavailable *exec.ExitError
		if ctx.Err() == nil && errors.As(err, &unavailable) && unavailable.ExitCode() == 2 {
			return "", false, nil
		}
		return "", false, err
	}
	var routes []firewallRoute
	if err := json.Unmarshal(output, &routes); err != nil {
		return "", false, err
	}
	for _, route := range routes {
		if route.Device == device && (route.Type == "" || route.Type == "unicast") {
			return validWANIPv4(route.Gateway), true, nil
		}
	}
	return "", false, nil
}

func probeGateway(ctx context.Context, device, gateway string) string {
	if exec.CommandContext(ctx, "/usr/bin/ping", "-4", "-n", "-c", "1", "-w", "4", "-I", device, gateway).Run() == nil {
		return "ok"
	}
	// A freshly reachable neighbour can have ICMP echo disabled.
	output, err := runCommand(ctx, ipBinary, "-4", "-json", "neigh", "show", "to", gateway, "dev", device)
	if err != nil {
		return "unverified"
	}
	var neighbours []struct {
		State []string `json:"state"`
	}
	if json.Unmarshal([]byte(output), &neighbours) == nil && len(neighbours) == 1 {
		if slices.Contains(neighbours[0].State, "REACHABLE") {
			return "ok"
		}
		if slices.Contains(neighbours[0].State, "FAILED") {
			return "failed"
		}
	}
	return "unverified"
}

func wanDialer(device string) net.Dialer {
	return net.Dialer{
		Timeout: 1500 * time.Millisecond,
		Control: func(_, _ string, socket syscall.RawConn) error {
			var bindErr error
			err := socket.Control(func(fd uintptr) {
				bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, device)
			})
			return errors.Join(err, bindErr)
		},
	}
}

// CheckWANResolver is the fixed DNS probe used by the unprivileged transient worker.
func CheckWANResolver(ctx context.Context, device, server string) bool {
	return ValidInterfaceName(device) && validWANIPv4(server) != "" && probeWANResolver(ctx, device, server)
}

func probeWANResolver(ctx context.Context, device, server string) bool {
	target := net.JoinHostPort(server, "53")
	dialer := wanDialer(device)
	lookup := func(ctx context.Context, name, transport string) (bool, error) {
		resolver := net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, protocol, _ string) (net.Conn, error) {
				if transport != "" {
					protocol = transport
				}
				return dialer.DialContext(ctx, protocol, target)
			},
		}
		records, err := resolver.LookupNS(ctx, name)
		return len(records) != 0, err
	}
	return verifyWANResolver(ctx, lookup)
}

func verifyWANResolver(ctx context.Context, lookup func(context.Context, string, string) (bool, error)) bool {
	const name = "example.com."
	// Keep the full normal query window and stay inside the worker's two seconds.
	ctx, cancel := context.WithTimeout(ctx, 1900*time.Millisecond)
	defer cancel()
	query, stop := context.WithTimeout(ctx, 1300*time.Millisecond)
	ok, err := lookup(query, name, "")
	stop()
	if err == nil {
		return ok
	}
	var timeout net.Error
	if ctx.Err() != nil || !errors.As(err, &timeout) || !timeout.Timeout() {
		return false
	}
	// A resolver can drop a particular UDP question. Require the original
	// answer over TCP AND a positive UDP control on that same resolver and NIC.
	if ok, err = lookup(ctx, name, "tcp4"); err != nil || !ok {
		return false
	}
	ok, err = lookup(ctx, "example.org.", "udp4")
	return err == nil && ok
}

const (
	wanProbeHost    = "one.one.one.one"
	wanProbeAddress = "1.1.1.1"
	wanProbeIP      = wanProbeAddress + ":443"
)

func probeWANTCP(ctx context.Context, device string) bool {
	dialer := wanDialer(device)
	for _, target := range []string{wanProbeIP, "8.8.8.8:443"} {
		connection, err := dialer.DialContext(ctx, "tcp4", target)
		if err == nil {
			connection.Close()
			return true
		}
	}
	return false
}

func wanHTTPSResponse(ctx context.Context, device, method, path string) (*http.Response, error) {
	dialer := wanDialer(device)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", wanProbeIP)
		},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, method, "https://"+wanProbeHost+path, nil)
	if err != nil {
		return nil, err
	}
	return client.Do(request)
}

func probeWANHTTPS(ctx context.Context, device string) bool {
	response, err := wanHTTPSResponse(ctx, device, http.MethodHead, "/")
	if err != nil {
		return false
	}
	defer response.Body.Close()
	return response.StatusCode >= 200 && response.StatusCode < 400
}

func observePublicWANIPv4(ctx context.Context, device string) string {
	response, err := wanHTTPSResponse(ctx, device, http.MethodGet, "/cdn-cgi/trace")
	if err != nil {
		return ""
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(data) > 4096 {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		raw, found := strings.CutPrefix(line, "ip=")
		if !found {
			continue
		}
		address, err := netip.ParseAddr(raw)
		if err == nil && address.Is4() && wanIPv4Scope([]string{address.String() + "/32"}) == "public" {
			return address.String()
		}
		return ""
	}
	return ""
}
