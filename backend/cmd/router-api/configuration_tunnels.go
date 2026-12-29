package main

import (
	"net/netip"

	p "github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

func (f configurationFiles) projectTransport(s *p.Services) (map[string]string, error) {
	t := &s.Transport
	t.Base, t.Active = "absent", "absent"
	t.Sources = []p.Feed{}
	t.Servers = []p.TransportServer{}
	var catalog proxy.Subscription
	if f[subscriptionReference] != nil {
		var ref proxy.CatalogReference
		if !f.reference("subscription", &ref) {
			return nil, errInvalidArchive
		}
		catalog.Report.ID = ref.ID
		catalog.LegacyIDs = ref.LegacyIDs
		catalog.LegacyRevision = ref.LegacyRevision
		for i, src := range ref.Sources {
			t.Sources = append(t.Sources, p.Feed{ID: aliasFor("feed", i), Managed: src.Managed, Internal: src.Internal, Interval: src.Interval})
		}
		for _, v := range ref.Servers {
			catalog.Servers = append(catalog.Servers, proxy.Server{Line: v.ID})
			t.Servers = append(t.Servers, p.TransportServer{ID: v.ID, Protocol: v.Protocol, Port: v.Port})
		}
	}
	if f[proxyReference] == nil {
		return nil, nil
	}
	var view proxySummary
	if !f.reference("proxy", &view) {
		return nil, errInvalidArchive
	}
	if view.Base != "" {
		t.Base = view.Base
	}
	if view.Active != "" {
		t.Active = view.Active
	}
	if view.Policy == nil {
		return nil, nil
	}
	profile, err := catalog.BindProfile(*view.Policy)
	if err != nil {
		return nil, errInvalidArchive
	}
	targets := map[string]string{"direct": "direct", "block": "block"}
	policy := &p.ProxyPolicy{Groups: []p.ProxyGroup{}, Rules: []p.ProxyRule{}}
	for i, g := range profile.Groups {
		id := aliasFor("group", i)
		targets["group:"+g.Name] = id
		policy.Groups = append(policy.Groups, p.ProxyGroup{ID: id, Members: g.Members, Selected: g.Selected})
	}
	policy.Default = targets[profile.Default]
	for _, r := range profile.Rules {
		policy.Rules = append(policy.Rules, p.ProxyRule{Source: r.Source, Network: r.Network, Match: r.Match, Domain: r.Domain, Target: targets[r.Target]})
	}
	t.Routing = policy
	return targets, nil
}

func (f configurationFiles) projectTunnels(s *p.Services) error {
	var view struct {
		Server    *vpn.Server
		Peers     []vpn.Peer
		Client    vpn.ClientProfile
		Remote    string `json:"remote_public"`
		ClientRev string `json:"client_revision"`
		ServerRev string `json:"server_revision"`
	}
	if !f.reference("wireguard", &view) || view.ClientRev == "" || view.ServerRev == "" || view.Server == nil && len(view.Peers) > 0 {
		return errInvalidArchive
	}
	if x := view.Server; x != nil {
		server := &p.VPNServer{Account: "wg-server", Address: x.Address.String(), Endpoint: x.Endpoint.String(), Peers: []p.VPNPeer{}}
		for i, v := range view.Peers {
			server.Peers = append(server.Peers, p.VPNPeer{ID: aliasFor("peer", i), Allowed: v.Allowed.String(), Zone: v.Zone, Target: v.Target.String()})
		}
		s.VPN.Server = server
	}
	if v := view.Client; view.Remote != "" {
		if !v.Valid() {
			return errInvalidArchive
		}
		optional := func(a netip.Addr) string {
			if !a.IsValid() {
				return ""
			}
			return a.String()
		}
		s.VPN.Client = &p.VPNClient{
			Account: "wg-client", Mode: v.Selected.Mode, MAC: v.Selected.MAC,
			IPv4: v.Selected.IPv4.String(), IPv6: optional(v.Selected.IPv6),
			Tunnel4: v.Tunnel4.String(), Tunnel6: optional(v.Tunnel6),
			Endpoint: v.Endpoint.String(), DNS: optional(v.DNS), Keepalive: v.Keepalive, Allowed: v.Allowed,
		}
	} else if v != (vpn.ClientProfile{}) {
		return errInvalidArchive
	}
	return nil
}
