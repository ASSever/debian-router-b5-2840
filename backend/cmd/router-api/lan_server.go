package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func loadLANTLSCertificate(stateDir string) (string, string, tls.Certificate, error) {
	dir := filepath.Join(stateDir, "tls-lan")
	cert, key := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if err := ensureLocalCertificate(stateDir, cert, key, network.LANHostname); err != nil {
		return "", "", tls.Certificate{}, err
	}
	if err := checkPrivateKeyPermissions(key); err != nil {
		return "", "", tls.Certificate{}, err
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	return cert, key, pair, err
}

func serveLAN(ctx context.Context, c *lanCertificates, handler http.Handler) {
	ports := []string{network.LANPort}
	if os.Getenv("ROUTER_LAN_443") == "yes" {
		ports = append(ports, "443")
	}
	v6 := optionalIPv6(os.Getenv("ROUTER_LAN_IPV6"))
	for _, port := range ports {
		go lanListener(ctx, c, handler, "tcp4", port, netip.Prefix{})
		if v6.IsValid() {
			go lanListener(ctx, c, handler, "tcp6", port, v6)
		}
	}
}

func optionalIPv6(s string) netip.Prefix {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Bits() != 64 || !p.Addr().Is6() || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() || p == p.Masked() {
		return netip.Prefix{}
	}
	return p
}

func assignedLAN(device string, p netip.Prefix) bool {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a.String() == p.String() {
			return true
		}
	}
	return false
}

func (c *lanCertificates) bound(name string, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ports[name] = ok
}

func lanListener(ctx context.Context, c *lanCertificates, handler http.Handler, family, port string, v6 netip.Prefix) {
	key := family + ":" + port
	for ctx.Err() == nil {
		device := network.LANDevice()
		host := ""
		if v6.IsValid() {
			host = v6.Addr().String()
		}
		if device != "" && (!v6.IsValid() || assignedLAN(device, v6)) {
			cfg := net.ListenConfig{Control: bindLANDevice(device)}
			listener, err := cfg.Listen(ctx, family, net.JoinHostPort(host, port))
			if err == nil {
				server := newHTTPServer(listener.Addr().String(), lanIngress(handler, v6, port))
				server.TLSConfig.GetCertificate = c.get
				server.TLSConfig.SessionTicketsDisabled = true
				server.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
					return context.WithValue(ctx, acceptedLAN{}, time.Now())
				}
				done := make(chan struct{})
				c.bound(key, true)
				go func() { defer close(done); _ = server.ServeTLS(listener, "", "") }()
				for device == network.LANDevice() && (!v6.IsValid() || assignedLAN(device, v6)) {
					select {
					case <-ctx.Done():
					case <-done:
					case <-time.After(time.Second):
						continue
					}
					break
				}
				c.bound(key, false)
				_ = server.Close()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func lanIngress(handler http.Handler, v6 netip.Prefix, port string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		config, err := network.ManagedLAN(network.LANProfilePath)
		if err != nil || config == nil {
			http.NotFound(w, r)
			return
		}
		prefix, err := netip.ParsePrefix(config.Address)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if v6.IsValid() {
			prefix = v6
		}
		local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if !ok {
			http.NotFound(w, r)
			return
		}
		remote, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || local.String() != net.JoinHostPort(prefix.Addr().String(), port) || !prefix.Contains(remote.Addr()) || (v6.IsValid() && !strings.EqualFold(r.TLS.ServerName, network.LANHostname)) {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	})
}
