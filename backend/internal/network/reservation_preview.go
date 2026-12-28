package network

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"slices"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// Only use an existing installation and a stable, confirmed LAN. Missing
// lease data must not be interpreted as a pool of available addresses.
func (m *StaticWANManager) reservationSnapshot(ctx context.Context, batch ReservationBatch) (reservationBase, error) {
	var b reservationBase
	config, err := ManagedLAN(m.lanPath())
	if err != nil || config == nil || ValidateLAN(*config) != nil {
		return b, ErrReservationsUnavailable
	}
	if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", lanDNSUnit); err != nil {
		return b, ErrReservationsUnavailable
	}
	b.zone, b.lan = roles.Active().LAN, *config
	data, exists, _, err := readStaticWANFile(m.reservationPath())
	if err != nil || !exists {
		return b, ErrReservationsUnavailable
	}
	if _, b.entries, err = parseReservationFile(data); err != nil {
		return b, ErrReservationsUnavailable
	}
	leases, err := m.LANDHCPLeases(ctx)
	if err != nil || leases.SkippedRows != 0 || leases.SourceUpdatedAt == nil {
		return b, ErrReservationsUnavailable
	}
	b.leases = leases.Entries
	if slices.ContainsFunc(batch.Items, func(v ReservationItem) bool { return v.ObservedAddress != "" }) {
		neighbors, err := ReadLANNeighbors(ctx)
		if err != nil || neighbors.Truncated || neighbors.Interface != LANDevice() {
			return b, ErrReservationsUnavailable
		}
		b.neighbors = neighbors.Entries
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return b, ErrReservationsUnavailable
	}
	b.own = map[string]bool{}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return b, ErrReservationsUnavailable
		}
		if prefix.Addr().Is4() {
			b.own[prefix.Addr().String()] = true
		}
	}
	if !b.own[netip.MustParsePrefix(config.Address).Addr().String()] {
		return b, ErrReservationsUnavailable
	}
	return b, nil
}

func (m *StaticWANManager) PreviewReservations(ctx context.Context, b ReservationBatch) (ReservationPreview, error) {
	var p ReservationPreview
	if err := b.CheckShape(); err != nil {
		return p, err
	}
	err := m.WithProjection(func() error {
		first, err := m.reservationSnapshot(ctx, b)
		if err != nil {
			return err
		}
		p, err = first.resolve(b)
		if err != nil {
			return err
		}
		second, err := m.reservationSnapshot(ctx, b)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(first, second) {
			return ErrReservationChanged
		}
		log, err := loadReservationLog(m.statePath)
		if err != nil {
			return err
		}
		p.IDPrefix = log.prefix()
		return ctx.Err()
	})
	if err != nil {
		return ReservationPreview{}, err
	}
	return p, nil
}
