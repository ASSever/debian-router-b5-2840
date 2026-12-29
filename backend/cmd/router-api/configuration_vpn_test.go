package main

import (
	"testing"

	p "github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

func TestVPNClientEmptyAddresses(t *testing.T) {
	f := configurationFiles{"reference/wireguard.json": []byte(`{
 "client_revision":"disabled","server_revision":"initial","remote_public":"test",
 "client":{"selected":{"ipv4":"192.0.2.22","mac":"02:00:00:00:00:22","mode":"kill"},
 "tunnel4":"10.88.0.1","endpoint":"198.51.100.8:51820","allowed_ips":"0.0.0.0/0"}}`)}
	var s p.Services
	if err := f.projectTunnels(&s); err != nil {
		t.Fatal(err)
	}
	c := s.VPN.Client
	if c == nil || c.IPv6 != "" || c.Tunnel6 != "" || c.DNS != "" || c.Keepalive != 0 || c.Allowed != "0.0.0.0/0" {
		t.Fatal("optional fields changed")
	}
}
