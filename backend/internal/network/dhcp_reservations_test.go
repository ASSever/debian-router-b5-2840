package network

import (
	"errors"
	"testing"
)

func TestReservationChanges(t *testing.T) {
	entry := DHCPReservation{MAC: "02:0A:00:00:00:01", Address: "192.168.10.20"}
	entries, err := updateReservations(defaultLAN, nil, ReservationChange{Reservation: &entry})
	if err != nil || len(entries) != 1 || entries[0].MAC != "02:0a:00:00:00:01" {
		t.Fatalf("create = %+v, %v", entries, err)
	}
	duplicate := DHCPReservation{MAC: "02:0a:00:00:00:02", Address: entry.Address}
	if _, err := updateReservations(defaultLAN, entries, ReservationChange{Reservation: &duplicate}); !errors.Is(err, ErrReservationConflict) {
		t.Fatalf("duplicate address error = %v", err)
	}
	for _, address := range []string{"192.168.10.0", "192.168.10.1", "192.168.10.255", "192.168.1.20"} {
		if validReservationAddress(defaultLAN, address) {
			t.Errorf("accepted reserved address %s", address)
		}
	}
	entries, err = updateReservations(defaultLAN, entries, ReservationChange{PreviousMAC: entry.MAC, Reservation: &duplicate})
	if err != nil || len(entries) != 1 || entries[0] != duplicate {
		t.Fatalf("edit = %+v, %v", entries, err)
	}
	entries, err = updateReservations(defaultLAN, entries, ReservationChange{PreviousMAC: duplicate.MAC})
	if err != nil || len(entries) != 0 {
		t.Fatalf("delete = %+v, %v", entries, err)
	}
}

func TestReservationExpectedAddress(t *testing.T) {
	first := DHCPReservation{MAC: "02:0a:00:00:00:01", Address: "192.168.10.20"}
	next := DHCPReservation{MAC: first.MAC, Address: "192.168.10.21"}
	change := ReservationChange{
		Zone: "enp2s0", PreviousMAC: first.MAC, PreviousAddress: first.Address,
		ObservedAddress: first.Address, Reservation: &next,
	}
	if err := ValidateReservationChange(change); err != nil {
		t.Fatal(err)
	}
	entries, err := updateReservations(defaultLAN, []DHCPReservation{first}, change)
	if err != nil || len(entries) != 1 || entries[0] != next {
		t.Fatalf("update = %+v, %v", entries, err)
	}
	for _, current := range [][]DHCPReservation{entries, nil} {
		if _, err := updateReservations(defaultLAN, current, change); !errors.Is(err, ErrReservationChanged) {
			t.Fatalf("stale edit or delete = %v", err)
		}
	}
	change.ObservedAddress, change.Reservation = "", nil
	if err := ValidateReservationChange(change); err != nil {
		t.Fatalf("delete while device is absent = %v", err)
	}
	change.PreviousAddress = ""
	if err := ValidateReservationChange(change); !errors.Is(err, ErrReservationInvalid) {
		t.Fatalf("delete without expected address = %v", err)
	}
}

func TestReservationLeaseBinding(t *testing.T) {
	const mac, otherMAC = "02:0a:00:00:00:01", "02:0a:00:00:00:02"
	const source, target = "192.168.10.20", "192.168.10.21"
	change := ReservationChange{
		Zone: "enp2s0", ObservedAddress: source,
		Reservation: &DHCPReservation{MAC: mac, Address: target},
	}
	tests := []struct {
		name      string
		leases    []LANDHCPLease
		confirmed bool
		err       error
	}{
		{name: "own lease", leases: []LANDHCPLease{{MAC: mac, Address: source}}, confirmed: true},
		{name: "empty snapshot"},
		{name: "reused observed IP", leases: []LANDHCPLease{{MAC: otherMAC, Address: source}}, err: ErrReservationUnconfirmed},
		{name: "foreign target lease", leases: []LANDHCPLease{{MAC: otherMAC, Address: target}}, err: ErrReservationLeaseConflict},
		{name: "own target lease", leases: []LANDHCPLease{{MAC: mac, Address: target}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			confirmed, err := reservationLeaseBinding(change, test.leases)
			if confirmed != test.confirmed || !errors.Is(err, test.err) {
				t.Fatalf("confirmed %v, error %v", confirmed, err)
			}
		})
	}
}
