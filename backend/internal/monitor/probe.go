package monitor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	OK              = "ok"
	DNSFailed       = "dns_failed"
	TransportFailed = "transport_failed"
)

type Details struct {
	Path     string `json:"path,omitempty"`
	Device   string `json:"device,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Revision string `json:"revision,omitempty"`
	TimedOut bool   `json:"timed_out"`
	Family   int    `json:"family,omitempty"`
}
type Sample struct {
	Target     string    `json:"target"`
	CheckedAt  time.Time `json:"checked_at"`
	Result     string    `json:"result"`
	DNS        string    `json:"dns"`
	Transport  string    `json:"transport"`
	DurationMS int64     `json:"duration_ms"`
	Details
}

func (cfg Config) Revision() string {
	data, _ := json.Marshal(cfg)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

type Prober struct {
	managed  bool
	resolve  func(context.Context, string, string) ([]netip.Addr, error)
	timeout  time.Duration
	dns      string
	revision string
}

func NewProber(cfg Config) Prober {
	return Prober{managed: cfg.managed, timeout: time.Duration(cfg.TimeoutSeconds) * time.Second, dns: cfg.DNSServer, revision: cfg.Revision()}
}

func (p Prober) CheckAll(ctx context.Context, targets []Target) []Sample {
	var workers sync.WaitGroup
	results := make([]Sample, len(targets))
	slots := make(chan struct{}, 4)
	for i, target := range targets {
		slots <- struct{}{}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			results[i] = p.check(ctx, target)
		}()
	}
	workers.Wait()
	return results
}

func deviceFor(path string) (string, error) {
	switch path {
	case "system":
		return "", nil
	case "local":
		return "lo", nil
	}
	r, err := roles.Runtime()
	if err != nil {
		return "", err
	}
	switch path {
	case "pppoe":
		return r.EffectiveWAN("pppoe")
	case "wan-vlan":
		return r.EffectiveWAN("vlan")
	default:
		return r.Resolve(path)
	}
}

func (p Prober) check(parent context.Context, t Target) (s Sample) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(parent, p.timeout)
	defer cancel()
	s = Sample{Target: t.Name, CheckedAt: started.UTC(), Transport: "skipped", DNS: "not_required", Result: "path_unavailable", Details: Details{Kind: t.Kind, Path: t.Path, Revision: p.revision}}
	var err error
	defer func() {
		s.DurationMS = time.Since(started).Milliseconds()
		var ne net.Error
		s.TimedOut = s.Result != OK && (errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout())
	}()
	s.Device, err = deviceFor(t.Path)
	if err != nil {
		return
	}
	dialer := deviceDialer(s.Device)
	ip, parseErr := netip.ParseAddr(t.host)
	addresses := []netip.Addr{ip}
	if parseErr != nil {
		lookup := p.resolve
		if lookup == nil {
			// Force Go DNS and bind UDP and TCP retries to the same device as the actual probe.
			resolver := &net.Resolver{PreferGo: true, Dial: func(c context.Context, network, addr string) (net.Conn, error) {
				if p.dns != "" {
					addr = p.dns
				}
				return dialer.DialContext(c, network, addr)
			}}
			lookup = resolver.LookupNetIP
		}
		addresses, err = lookup(ctx, "ip", t.host)
		if err != nil || len(addresses) == 0 {
			s.DNS = "failed"
			s.Result = DNSFailed
			return
		}
		s.DNS = OK
	}
	deadline, _ := ctx.Deadline()
	for i, addr := range addresses {
		if ctx.Err() != nil {
			break
		}
		addr = addr.Unmap()
		if addr.Is4() {
			s.Family = 4
		} else {
			s.Family = 6
		}
		if p.managed && !allowedAddress(t, addr) || t.Path != "system" && (addr.IsLoopback() != (t.Path == "local") || addr.IsMulticast() || addr.IsUnspecified()) {
			s.Result = "path_denied"
			continue
		}
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addresses)-i))
		err = probeAddress(attempt, t, addr, dialer, &s)
		stop()
		if err == nil {
			s.Result = OK
			break
		}
	}
	return
}

func probeAddress(ctx context.Context, t Target, ip netip.Addr, d net.Dialer, s *Sample) error {
	address := net.JoinHostPort(ip.String(), t.port)
	if t.Kind == "dns" {
		s.DNS = "failed"
		s.Result = DNSFailed
		if err := queryDNS(ctx, d, address, t.Query); err != nil {
			return err
		}
		s.DNS = OK
		return nil
	}
	s.Transport = "failed"
	s.Result = TransportFailed
	if t.Kind == "icmp" {
		s.Result = "icmp_failed"
		if err := echo(ctx, s.Device, ip); err != nil {
			return err
		}
		s.Transport = OK
		return nil
	}
	c, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer c.Close()
	s.Transport = OK
	if t.Kind != "https" {
		return nil
	}
	s.Result = "tls_failed"
	secure := tls.Client(c, &tls.Config{ServerName: t.TLSName, MinVersion: tls.VersionTLS12})
	if err := secure.HandshakeContext(ctx); err != nil {
		return err
	}
	// One authenticated HEAD only. No proxy environment, redirect or body download.
	s.Result = "http_failed"
	transport := &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return secure, nil }, DisableKeepAlives: true, MaxResponseHeaderBytes: 16384}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+net.JoinHostPort(t.TLSName, t.port)+"/", nil)
	if err != nil {
		return err
	}
	response, err := transport.RoundTrip(req)
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 400 {
		return errors.New("unsuccessful HTTP status")
	}
	return nil
}
