package portable

import (
	"errors"
	"reflect"
	"slices"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

var errLinked = errors.New("incomplete or inconsistent linked network")

// Use the same order as configplan.named. Unmentioned items retain
// their slots. Fill the other slots in candidate order, then append.
func linkedItems[T any](old []T, edit Collection[T], key func(T) string) ([]T, error) {
	if edit.Mode == "replace" && value(edit.Destructive) && edit.Delete == nil {
		return list(edit.Items), nil
	}
	if edit.Mode != "merge" {
		return nil, errLinked
	}
	out := make([]T, 0, len(old)+len(edit.Items))
	deleted := map[string]bool{}
	for _, id := range value(edit.Delete) {
		deleted[id] = true
	}
	mentioned := map[string]bool{}
	for _, item := range edit.Items {
		mentioned[key(item)] = true
	}
	pending := edit.Items
	for _, item := range old {
		id := key(item)
		if deleted[id] {
			delete(deleted, id)
			continue
		}
		if mentioned[id] {
			item, pending = pending[0], pending[1:]
		}
		out = append(out, item)
	}
	if len(deleted) != 0 {
		return nil, errLinked
	}
	return append(out, pending...), nil
}

// ResolveLinked operates on a strictly decoded complete network envelope.
// The result is a re-exportable document, with no pending delete commands.
func (d Document) ResolveLinked(before Document, replaceProfiles bool) (Document, error) {
	d = d.Canonical()
	s, old := d.Sections, before.Sections
	if s.Network == nil || s.Rules == nil || s.LAN == nil || old.Network == nil || old.Rules == nil || old.LAN == nil {
		return Document{}, errLinked
	}
	n := s.Network
	// These lists have no stable IDs. Appending is safe by default.
	// Replacing existing entries requires separate, revision-bound intent.
	a, b := old.Network, n
	if !replaceProfiles && (changedPrefix(a.DNS.Records, b.DNS.Records) ||
		changedPrefix(a.Edge.Forwards, b.Edge.Forwards) || changedPrefix(a.Edge.Devices, b.Edge.Devices) ||
		changedPrefix(a.Edge.Allow, b.Edge.Allow) || changedPrefix(a.Edge.Block, b.Edge.Block) ||
		changedPrefix(a.Routing.Routes, b.Routing.Routes) || changedPrefix(a.Routing.Paths, b.Routing.Paths)) {
		return Document{}, errLinked
	}
	if n.Edge.IGD == nil {
		n.Edge.IGD = a.Edge.IGD
	} else if !replaceProfiles && !reflect.DeepEqual(n.Edge.IGD, a.Edge.IGD) {
		return Document{}, errLinked
	}
	if n.DNS.Resolver == nil {
		n.DNS.Resolver = a.DNS.Resolver
	}
	lan := *s.LAN
	if lan.DHCP == nil {
		lan.DHCP = old.LAN.DHCP
	} else if prev := old.LAN.DHCP; prev != nil {
		h := *lan.DHCP
		if h.Gateway == nil {
			h.Gateway = prev.Gateway
		}
		if h.DNS == nil {
			h.DNS = prev.DNS
		}
		if h.Domain == nil {
			h.Domain = prev.Domain
		}
		if h.NTP == nil {
			h.NTP = prev.NTP
		}
		lan.DHCP = &h
	}
	d.Sections.LAN = &lan
	entries, err := linkedItems(old.Network.Reservations.Items, n.Reservations, func(r Reservation) string { return r.ID })
	if err != nil {
		return Document{}, err
	}
	policies, err := linkedItems(old.Rules.Items, *s.Rules, func(r Rule) string { return r.ID })
	if err != nil {
		return Document{}, err
	}
	if s.Rules.Mode == "merge" {
		comments := map[string]*string{}
		for _, rule := range old.Rules.Items {
			comments[rule.ID] = rule.Comment
		}
		for i, rule := range policies {
			if rule.Comment == nil {
				policies[i].Comment = comments[rule.ID]
			}
		}
	}
	n.Reservations = Collection[Reservation]{Mode: "merge", Items: entries}
	d.Sections.Rules = &Collection[Rule]{Mode: "merge", Items: policies}
	d = d.Canonical()
	if _, err = Encode(d); err != nil {
		return Document{}, err
	}
	return d, nil
}

func changedPrefix[T any](old, next []T) bool {
	return len(old) > 0 && (len(old) > len(next) || !reflect.DeepEqual(old, next[:len(old)]))
}

// Materialize only network owners. Preserve implicit legacy DHCP defaults
// when the document is unchanged. The caller verifies the whole export.
func (d Document) LinkedOwners(c network.ConfirmedNetwork) (network.ConfirmedNetwork, error) {
	before, _, err := Applied(c)
	if err != nil {
		return c, err
	}
	s := d.Sections
	n := s.Network
	old := before.Sections.Network
	if n == nil || s.LAN == nil || s.Rules == nil || n.Routing.Backup != nil || n.Edge.Enabled != c.Enabled || n.Edge.Zoned != c.Zoned {
		return c, errLinked
	}
	if !reflect.DeepEqual(s.LAN.DHCP, before.Sections.LAN.DHCP) {
		if s.LAN.DHCP == nil || !s.LAN.DHCP.Enabled {
			return c, errLinked
		}
		c.LAN.DHCP = s.LAN.config().DHCP
	}
	if !slices.Equal(n.Reservations.Items, old.Reservations.Items) {
		c.Reservations = make([]network.DHCPReservation, 0, len(n.Reservations.Items))
		for _, r := range n.Reservations.Items {
			if network.ReservationID(r.MAC) != r.ID {
				return c, errLinked
			}
			c.Reservations = append(c.Reservations, network.DHCPReservation{MAC: r.MAC, Address: r.Address})
		}
	}
	if !reflect.DeepEqual(old.DNS, n.DNS) {
		c.DNS = n.DNS.config()
	}
	if n.Edge.IGD != nil {
		c.IGD = n.Edge.IGD
	}
	if !reflect.DeepEqual(old.Edge, n.Edge) || !reflect.DeepEqual(before.Sections.Rules, s.Rules) {
		c.Rules = n.Edge.config(s.Rules)
	}
	if !reflect.DeepEqual(old.Routing, n.Routing) {
		c.Routing = n.Routing.config()
	}
	return c, nil
}
