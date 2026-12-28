package network

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const maxReservations = 128

type DHCPReservation struct {
	MAC     string `json:"mac"`
	Address string `json:"address"`
}

type ReservationChange struct {
	PreviousMAC     string           `json:"previous_mac,omitempty"`
	PreviousAddress string           `json:"previous_address,omitempty"`
	Reservation     *DHCPReservation `json:"reservation,omitempty"`
	ExpectedZone    string           `json:"expected_zone,omitempty"`
	Zone            string           `json:"zone,omitempty"`
	ObservedAddress string           `json:"observed_address,omitempty"`
}

type DHCPReservations struct {
	Zone    string            `json:"zone"`
	Managed bool              `json:"managed"`
	Entries []DHCPReservation `json:"entries"`
}

var (
	ErrReservationInvalid       = errors.New("invalid_reservation")
	ErrReservationConflict      = errors.New("reservation_conflict")
	ErrReservationMissing       = errors.New("reservation_missing")
	ErrReservationLimit         = errors.New("reservation_limit")
	ErrReservationChanged       = errors.New("reservation_changed")
	ErrReservationLeaseConflict = errors.New("reservation_lease_conflict")
	ErrReservationUnconfirmed   = errors.New("reservation_device_unconfirmed")
	ErrReservationsUnavailable  = errors.New("reservations_unavailable")
)

func ValidateReservationChange(change ReservationChange) error {
	if change.PreviousMAC != "" && normalizeReservationMAC(change.PreviousMAC) == "" ||
		change.PreviousAddress != "" && (change.PreviousMAC == "" || !reservationIPv4(change.PreviousAddress)) ||
		change.ObservedAddress != "" && (change.Zone == "" || change.Reservation == nil || !reservationIPv4(change.ObservedAddress)) ||
		len(change.Zone) > 15 || len(change.ExpectedZone) > 15 {
		return ErrReservationInvalid
	}
	if change.ExpectedZone != "" && (change.Zone != "" && change.Zone != change.ExpectedZone ||
		change.PreviousMAC != "" && change.PreviousAddress == "") {
		return ErrReservationInvalid
	}
	if change.Zone != "" {
		if change.PreviousMAC != "" && change.PreviousAddress == "" ||
			change.Reservation != nil && (change.ObservedAddress == "" ||
				change.PreviousMAC != "" && normalizeReservationMAC(change.PreviousMAC) != normalizeReservationMAC(change.Reservation.MAC)) {
			return ErrReservationInvalid
		}
	}
	if change.Reservation == nil {
		if change.PreviousMAC == "" {
			return ErrReservationInvalid
		}
	} else if normalizeReservationMAC(change.Reservation.MAC) == "" || !reservationIPv4(change.Reservation.Address) {
		return ErrReservationInvalid
	}
	return nil
}

func reservationIPv4(value string) bool {
	ip, err := netip.ParseAddr(value)
	return err == nil && ip.Is4()
}

func normalizeReservationMAC(value string) string {
	if !validWANMAC(value) {
		return ""
	}
	mac, _ := net.ParseMAC(value)
	return mac.String()
}

func validReservationAddress(config LANConfig, value string) bool {
	prefix := netip.MustParsePrefix(config.Address)
	address, err := netip.ParseAddr(value)
	return err == nil && address != prefix.Addr() && usableLANAddress(prefix.Masked(), address)
}

func (m *StaticWANManager) reservationPath() string {
	return filepath.Join(filepath.Dir(m.configPath), "20-router-dhcp.hosts")
}

func (m *StaticWANManager) readReservations() ([]byte, []DHCPReservation, error) {
	data, _, _, err := readStaticWANFile(m.reservationPath())
	if err != nil {
		return data, nil, err
	}
	return parseReservationFile(data)
}

func parseReservationFile(data []byte) ([]byte, []DHCPReservation, error) {
	entries := []DHCPReservation{}
	if len(data) == 0 {
		return data, entries, nil
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		mac, address, ok := strings.Cut(line, ",")
		ip, err := netip.ParseAddr(address)
		if !ok || mac == "" || normalizeReservationMAC(mac) != mac || err != nil || !ip.Is4() || len(entries) >= maxReservations {
			return nil, nil, errors.New("invalid DHCP reservation file")
		}
		entries = append(entries, DHCPReservation{MAC: mac, Address: address})
	}
	return data, entries, nil
}

func (m *StaticWANManager) ListDHCPReservations() (DHCPReservations, error) {
	var result DHCPReservations
	err := withFileLock(wanLockPath(m.statePath), func() error {
		config, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		result.Zone = roles.Active().LAN
		result.Managed = config != nil
		_, result.Entries, err = m.readReservations()
		return err
	})
	return result, err
}

func updateReservations(config LANConfig, entries []DHCPReservation, change ReservationChange) ([]DHCPReservation, error) {
	if change.PreviousMAC != "" {
		old := normalizeReservationMAC(change.PreviousMAC)
		if old == "" {
			return nil, ErrReservationInvalid
		}
		index := slices.IndexFunc(entries, func(entry DHCPReservation) bool { return entry.MAC == old })
		if index < 0 {
			if change.PreviousAddress != "" {
				return nil, ErrReservationChanged
			}
			return nil, ErrReservationMissing
		}
		if change.PreviousAddress != "" && entries[index].Address != change.PreviousAddress {
			return nil, ErrReservationChanged
		}
		entries = slices.Delete(entries, index, index+1)
	}
	if change.Reservation == nil {
		if change.PreviousMAC == "" {
			return nil, ErrReservationInvalid
		}
		return entries, nil
	}
	entry := *change.Reservation
	entry.MAC = normalizeReservationMAC(entry.MAC)
	if entry.MAC == "" || !validReservationAddress(config, entry.Address) {
		return nil, ErrReservationInvalid
	}
	for _, other := range entries {
		if entry.MAC == other.MAC || entry.Address == other.Address {
			return nil, ErrReservationConflict
		}
	}
	if len(entries) >= maxReservations {
		return nil, ErrReservationLimit
	}
	entries = append(entries, entry)
	slices.SortFunc(entries, func(a, b DHCPReservation) int { return strings.Compare(a.MAC, b.MAC) })
	return entries, nil
}

func (m *StaticWANManager) ChangeDHCPReservation(ctx context.Context, change ReservationChange) error {
	if err := ValidateReservationChange(change); err != nil {
		return err
	}
	return withFileLock(wanLockPath(m.statePath), func() error {
		if err := requireStableNetwork(m.statePath); err != nil {
			return err
		}
		config, err := ManagedLAN(m.lanPath())
		if err != nil {
			return err
		}
		if config == nil {
			return ErrReservationsUnavailable
		}
		// The list belongs to the physical role even when a bridge serves LAN.
		zone := roles.Active().LAN
		if change.ExpectedZone != "" && change.ExpectedZone != zone {
			return ErrReservationChanged
		}
		if change.Zone != "" && change.Zone != zone {
			return ErrReservationUnconfirmed
		}
		if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "is-active", lanDNSUnit); err != nil {
			return ErrReservationsUnavailable
		}
		previous, entries, err := m.readReservations()
		if err != nil {
			return err
		}
		entries, err = updateReservations(*config, entries, change)
		if err != nil {
			return err
		}
		if change.Reservation != nil {
			if err := m.checkReservationBinding(ctx, *config, change); err != nil {
				return err
			}
		}
		var content strings.Builder
		for _, entry := range entries {
			content.WriteString(entry.MAC + "," + entry.Address + "\n")
		}
		path := m.reservationPath()
		if err := writeAtomicFile(path, []byte(content.String()), 0644); err != nil {
			return err
		}
		if err := m.reloadLANDNS(ctx); err != nil {
			if restoreErr := writeAtomicFile(path, previous, 0644); restoreErr != nil {
				return errors.Join(err, restoreErr)
			}
			restoreCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			return errors.Join(err, m.reloadLANDNS(restoreCtx))
		}
		return nil
	})
}

func (m *StaticWANManager) checkReservationBinding(ctx context.Context, config LANConfig, change ReservationChange) error {
	if change.ObservedAddress != "" && !validReservationAddress(config, change.ObservedAddress) {
		return ErrReservationUnconfirmed
	}
	leases, err := m.LANDHCPLeases(ctx)
	if err != nil || leases.SkippedRows != 0 {
		return ErrReservationsUnavailable
	}
	confirmed, err := reservationLeaseBinding(change, leases.Entries)
	if err != nil || change.ObservedAddress == "" {
		return err
	}
	neighbors, err := ReadLANNeighbors(ctx)
	if err != nil || neighbors.Interface != LANDevice() || neighbors.Truncated {
		return ErrReservationsUnavailable
	}
	return reservationNeighborBinding(change, confirmed, neighbors.Entries)
}

func reservationNeighborBinding(change ReservationChange, confirmed bool, neighbors []LANNeighbor) error {
	mac := normalizeReservationMAC(change.Reservation.MAC)
	for _, entry := range neighbors {
		if entry.Address != change.ObservedAddress || entry.State != "REACHABLE" {
			continue
		}
		if entry.MAC != mac {
			return ErrReservationUnconfirmed
		}
		confirmed = true
	}
	if !confirmed {
		return ErrReservationUnconfirmed
	}
	return nil
}

func reservationLeaseBinding(change ReservationChange, leases []LANDHCPLease) (bool, error) {
	mac := normalizeReservationMAC(change.Reservation.MAC)
	confirmed := false
	for _, lease := range leases {
		if lease.Address == change.Reservation.Address && lease.MAC != mac {
			return false, ErrReservationLeaseConflict
		}
		if lease.Address == change.ObservedAddress {
			if lease.MAC != mac {
				return false, ErrReservationUnconfirmed
			}
			confirmed = true
		}
	}
	return confirmed, nil
}
