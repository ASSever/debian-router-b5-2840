package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Each entry permits exactly one destination and source role. DNS answers
// are displayed only and never become destinations of subsequent probes.
type Endpoint struct {
	Path    string `json:"path"`
	Address string `json:"address"`
	Port    uint16 `json:"port,omitempty"`
	Query   string `json:"query,omitempty"`
}
type Request struct {
	Operation string   `json:"operation"`
	Target    Endpoint `json:"target"`
	Count     int      `json:"count,omitempty"`
}
type Outcome struct {
	State    string   `json:"state"`
	Duration int64    `json:"duration_ms"`
	Device   string   `json:"device,omitempty"`
	Lines    []string `json:"lines"`
}

func (e Endpoint) valid() bool {
	ip, err := netip.ParseAddr(e.Address)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != e.Address || ip.IsLoopback() != (e.Path == "local") || (!ip.IsLoopback() && !ip.IsGlobalUnicast()) {
		return false
	}
	switch e.Path {
	case "local", "wan", "lan", "management", "pppoe", "wan-vlan":
	default:
		return false
	}
	if e.Query == "" {
		return true
	}
	_, err = netip.ParseAddr(e.Query)
	return err != nil && strings.Contains(e.Query, ".") && validHost(e.Query)
}

func Endpoints(path string) ([]Endpoint, error) {
	result := []Endpoint{{Path: "local", Address: "127.0.0.1", Port: 8081}, {Path: "local", Address: "::1"}}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return result, nil
	}
	bad := errors.New("invalid diagnostic allowlist")
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 8192 {
		return nil, bad
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, bad
	}
	defer file.Close()
	var extra []Endpoint
	d := json.NewDecoder(io.LimitReader(file, 8193))
	d.DisallowUnknownFields()
	if d.Decode(&extra) != nil || extra == nil || d.Decode(new(any)) != io.EOF || len(extra) > 16 {
		return nil, bad
	}
	for _, e := range extra {
		if !e.valid() {
			return nil, bad
		}
		result = append(result, e)
	}
	return result, nil
}

func (q Request) Allowed(list []Endpoint) bool {
	if q.Operation == "conntrack" {
		return q.Target == (Endpoint{}) && q.Count == 0
	}
	if !q.Target.valid() {
		return false
	}
	found := false
	for _, e := range list {
		if e == q.Target {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	if q.Operation == "ping" {
		return q.Count >= 1 && q.Count <= 4
	}
	if q.Count != 0 {
		return false
	}
	switch q.Operation {
	case "route", "traceroute":
		return true
	case "tcp":
		return q.Target.Port > 0
	case "dns_a", "dns_aaaa":
		return q.Target.Query != ""
	}
	return false
}

func RunDiagnostic(parent context.Context, q Request, list []Endpoint) (out Outcome) {
	start := time.Now()
	out.Lines = []string{}
	out.State = "invalid"
	if !q.Allowed(list) {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	defer func() {
		out.Duration = time.Since(start).Milliseconds()
		if ctx.Err() == context.Canceled {
			out.State = "canceled"
		} else if ctx.Err() != nil {
			out.State = "timeout"
		}
	}()
	out.State = "unavailable"
	if q.Operation == "conntrack" {
		for _, key := range []string{"count", "max"} {
			data, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_" + key)
			if err != nil {
				return
			}
			n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
			if err != nil {
				return
			}
			out.Lines = append(out.Lines, fmt.Sprintf("%s = %d", key, n))
		}
		out.State = OK
		return
	}
	e := q.Target
	ip := netip.MustParseAddr(e.Address)
	device, err := deviceFor(e.Path)
	if err != nil || device == "" {
		return
	}
	out.Device = device
	dialer := deviceDialer(device)
	out.State = OK
	switch q.Operation {
	case "ping":
		successes := 0
		for i := 0; i < q.Count; i++ {
			if ctx.Err() != nil {
				break
			}
			attempt, stop := context.WithTimeout(ctx, 1200*time.Millisecond)
			before := time.Now()
			err = echo(attempt, device, ip)
			stop()
			if err != nil {
				out.Lines = append(out.Lines, "—")
				continue
			}
			successes++
			out.Lines = append(out.Lines, fmt.Sprintf("%.2f ms", float64(time.Since(before).Microseconds())/1000))
		}
		if successes == 0 {
			out.State = "icmp_failed"
		} else if successes != q.Count {
			out.State = "partial"
		}
		return
	case "tcp":
		var c net.Conn
		c, err = dialer.DialContext(ctx, "tcp", net.JoinHostPort(e.Address, strconv.Itoa(int(e.Port))))
		if err == nil {
			c.Close()
		} else {
			out.State = TransportFailed
		}
	case "dns_a", "dns_aaaa":
		kind := dnsmessage.TypeA
		if q.Operation == "dns_aaaa" {
			kind = dnsmessage.TypeAAAA
		}
		out.Lines, err = lookup(ctx, dialer, net.JoinHostPort(e.Address, "53"), e.Query, kind)
		if err != nil {
			out.State = DNSFailed
		}
	case "route", "traceroute":
		return runTool(ctx, q, device)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		out.State = "timeout"
	}
	return
}

func runTool(ctx context.Context, q Request, device string) Outcome {
	out := Outcome{Device: device, State: "unavailable", Lines: []string{}}
	addr := q.Target.Address
	cmd := exec.CommandContext(ctx, "/usr/sbin/ip", "-j", "route", "get", addr, "oif", device)
	if q.Operation == "traceroute" {
		cmd = exec.CommandContext(ctx, "/usr/sbin/traceroute", "-n", "-N", "1", "-q", "1", "-w", "1", "-m", "6", "-i", device, addr)
	}
	cmd.Env = []string{"LC_ALL=C"}
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return out
	}
	buf, err := io.ReadAll(io.LimitReader(pipe, 4097))
	pipe.Close()
	if cmd.Wait() != nil || err != nil || len(buf) > 4096 {
		return out
	}
	if q.Operation == "route" {
		var routes []struct{ Dev, Gateway, Prefsrc string }
		if json.Unmarshal(buf, &routes) != nil || len(routes) != 1 || routes[0].Dev != device {
			return out
		}
		out.Lines = append(out.Lines, device)
		for _, value := range []string{routes[0].Gateway, routes[0].Prefsrc} {
			if ip, err := netip.ParseAddr(value); err == nil {
				out.Lines = append(out.Lines, ip.String())
			}
		}
		out.State = OK
		return out
	}
	out.State = "incomplete"
	for _, row := range bytes.Split(buf, []byte("\n")) {
		f := strings.Fields(string(row))
		if len(f) < 2 {
			continue
		}
		hop, err := strconv.Atoi(f[0])
		if err != nil || hop < 1 || hop > 6 {
			continue
		}
		if ip, err := netip.ParseAddr(f[1]); err == nil {
			out.Lines = append(out.Lines, fmt.Sprintf("%d  %s", hop, ip))
			if ip.String() == addr && !strings.Contains(string(row), "!") {
				out.State = OK
			}
		} else {
			out.Lines = append(out.Lines, fmt.Sprintf("%d  *", hop))
		}
	}
	return out
}
