package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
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

func serveLAN(ctx context.Context, dataDir string, handler http.Handler) error {
	_, _, certificate, err := loadLANTLSCertificate(dataDir)
	if err != nil {
		return err
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var server *http.Server
		defer func() {
			if server != nil {
				_ = server.Close()
			}
		}()
		var bound string
		for ctx.Err() == nil {
			device := network.LANDevice()
			if device != bound {
				if server != nil {
					_ = server.Close()
					server, bound = nil, ""
				}
				listenerConfig := net.ListenConfig{Control: bindLANDevice(device)}
				listener, err := listenerConfig.Listen(ctx, "tcp4", ":"+network.LANPort)
				if err == nil {
					active := newHTTPServer(listener.Addr().String(), lanIngress(handler))
					active.TLSConfig.Certificates = []tls.Certificate{certificate}
					server, bound = active, device
					go func() {
						if err := active.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
							log.Printf("serve LAN HTTPS: %v", err)
						}
					}()
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return nil
}

func lanIngress(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		config, err := network.ManagedLAN(network.LANProfilePath)
		if err != nil || config == nil {
			http.NotFound(w, r)
			return
		}
		prefix := netip.MustParsePrefix(config.Address)
		clientHost, _, _ := net.SplitHostPort(r.RemoteAddr)
		client, err := netip.ParseAddr(clientHost)
		if lanRequestAddress(r) != prefix.Addr().String() || err != nil || !prefix.Contains(client) {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	})
}
