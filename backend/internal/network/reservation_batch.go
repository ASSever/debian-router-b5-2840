package network

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Keep room for diagnostics above the 128-entry limit. An invalid document
// never yields a list from which a caller could install a valid subset.
const MaxBatchRows = 256

type ReservationBatch struct {
	ExpectedZone string             `json:"expected_zone,omitempty"`
	Mode         string             `json:"mode,omitempty"`
	Destructive  bool               `json:"destructive,omitempty"`
	Items        []ReservationItem  `json:"items"`
	Delete       []string           `json:"delete,omitempty"`
	Target       *ReservationSubnet `json:"target,omitempty"`
}

type ReservationSubnet struct {
	Address string `json:"address"`
	Gateway string `json:"gateway,omitempty"`
}

type ReservationItem struct {
	Zone            string `json:"zone,omitempty"`
	ObservedAddress string `json:"observed_address,omitempty"`
	ID              string `json:"id,omitempty"`
	MAC             string `json:"mac,omitempty"`
	Address         string `json:"address,omitempty"`
}

type ReservationRow struct {
	InputID string `json:"input_id,omitempty"`
	Index   int    `json:"index,omitempty"`
	Source  string `json:"source"`
	Action  string `json:"action"`
	ID      string `json:"id,omitempty"`
	MAC     string `json:"mac,omitempty"`
	Address string `json:"address,omitempty"`
	Before  string `json:"before,omitempty"`
	Error   string `json:"error,omitempty"`
	Warning string `json:"warning,omitempty"`
}

type ReservationPreview struct {
	IDPrefix string            `json:"id_prefix,omitempty"`
	Zone     string            `json:"zone"`
	Revision string            `json:"revision"`
	Mode     string            `json:"mode"`
	Valid    bool              `json:"valid"`
	Rows     []ReservationRow  `json:"rows"`
	Final    []DHCPReservation `json:"final"`
	Order    []string          `json:"order"`
}

func ReservationID(mac string) string { return "host-" + strings.ReplaceAll(mac, ":", "") }

func (b ReservationBatch) CheckShape() error {
	if len(b.ExpectedZone) > 15 || b.Items == nil || len(b.Items) > MaxBatchRows || len(b.Delete) > maxReservations ||
		(b.Mode != "" && b.Mode != "merge" && b.Mode != "replace") ||
		b.Mode == "replace" && b.Delete != nil ||
		b.Destructive != (b.Mode == "replace" || len(b.Delete) > 0) {
		return ErrReservationInvalid
	}
	if b.Target != nil {
		p, err := netip.ParsePrefix(b.Target.Address)
		if err != nil || !p.Addr().Is4() || p.Bits() < 1 || p.Bits() > 30 || !usableLANAddress(p.Masked(), p.Addr()) {
			return ErrReservationInvalid
		}
		if b.Target.Gateway != "" {
			g, err := netip.ParseAddr(b.Target.Gateway)
			if err != nil || !usableLANAddress(p.Masked(), g) {
				return ErrReservationInvalid
			}
		}
	}
	return nil
}

type reservationBase struct {
	neighbors []LANNeighbor
	zone      string
	lan       LANConfig
	entries   []DHCPReservation
	leases    []LANDHCPLease
	own       map[string]bool
}

func (base reservationBase) revision() string {
	// The revision covers the persistent owners. Live leases and local
	// addresses must be rechecked even when the revision matches.
	data, _ := json.Marshal([]any{base.zone, base.lan, base.entries})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (base reservationBase) subnet() ReservationSubnet {
	s := ReservationSubnet{Address: base.lan.Address}
	if base.lan.DHCP != nil {
		s.Gateway = base.lan.DHCP.Gateway
	}
	return s
}

func (r *ReservationRow) reject(code string) {
	if r.Error == "" {
		r.Action = "conflict"
		r.Error = code
	}
}

var reservationObjectID = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,63}$")
var assignedID = regexp.MustCompile("^host-[0-9a-f]{12}$")

func (base reservationBase) checkObservation(item ReservationItem, r *ReservationRow) {
	if item.Zone == "" && item.ObservedAddress == "" {
		return
	}
	change := ReservationChange{Zone: item.Zone, ObservedAddress: item.ObservedAddress, Reservation: &DHCPReservation{MAC: r.MAC, Address: r.Address}}
	if item.Zone != base.zone || ValidateReservationChange(change) != nil || !validReservationAddress(base.lan, item.ObservedAddress) {
		r.reject("device_unconfirmed")
		return
	}
	confirmed, err := reservationLeaseBinding(change, base.leases)
	if err != nil || reservationNeighborBinding(change, confirmed, base.neighbors) != nil {
		r.reject("device_unconfirmed")
	}
}

func batchRow(item ReservationItem, index int) ReservationRow {
	row := ReservationRow{Source: "items", Index: index, Action: "add"}
	row.MAC = normalizeReservationMAC(strings.TrimSpace(item.MAC))
	if row.MAC == "" {
		row.reject("invalid_mac")
	} else {
		row.ID = ReservationID(row.MAC)
		if item.ID != "" {
			if !reservationObjectID.MatchString(item.ID) || assignedID.MatchString(item.ID) && item.ID != row.ID {
				row.reject("id_mismatch")
			} else {
				row.InputID = item.ID
			}
		}
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(item.Address))
	if err != nil || !ip.Is4() {
		row.reject("invalid_ipv4")
	} else {
		row.Address = ip.String()
	}
	return row
}

// resolve preserves source positions even when diagnostics also involve a
// retained entry. A deleted address stays occupied throughout this preview.
func (base reservationBase) resolve(b ReservationBatch) (ReservationPreview, error) {
	if err := b.CheckShape(); err != nil {
		return ReservationPreview{}, err
	}
	if b.ExpectedZone != "" && b.ExpectedZone != base.zone {
		return ReservationPreview{}, ErrReservationChanged
	}
	if b.Mode == "" {
		b.Mode = "merge"
	}
	p := ReservationPreview{Zone: base.zone, Revision: base.revision(), Mode: b.Mode, Rows: []ReservationRow{}, Order: []string{"review", "recheck"}}
	subnet := base.subnet()
	if b.Target != nil && *b.Target != subnet {
		subnet = *b.Target
		p.Order = []string{"review", "stage_reservations", "switch_lan_under_guard", "recheck", "renew_clients"}
	}
	old, occupied := map[string]DHCPReservation{}, map[string]string{}
	for _, v := range base.entries {
		id := ReservationID(v.MAC)
		if _, ok := old[id]; ok || occupied[v.Address] != "" {
			return ReservationPreview{}, ErrReservationsUnavailable
		}
		old[id] = v
		occupied[v.Address] = v.MAC
	}
	touched, addresses, inputIDs := map[string]int{}, map[string]int{}, map[string]int{}
	for i, item := range b.Items {
		r := batchRow(item, i+1)
		base.checkObservation(item, &r)
		if r.InputID != "" {
			if j, ok := inputIDs[r.InputID]; ok {
				p.Rows[j].reject("duplicate_id")
				r.reject("duplicate_id")
			}
			inputIDs[r.InputID] = len(p.Rows)
		}
		if prev, ok := old[r.ID]; ok && r.Error == "" {
			r.Action = "change"
			r.Before = prev.Address
			if prev.Address == r.Address {
				r.Action = "unchanged"
			}
		}
		if r.ID != "" {
			if j, ok := touched[r.ID]; ok {
				p.Rows[j].reject("duplicate_mac")
				r.reject("duplicate_mac")
			}
			touched[r.ID] = len(p.Rows)
		}
		if r.Address != "" {
			if j, ok := addresses[r.Address]; ok {
				p.Rows[j].reject("duplicate_ip")
				r.reject("duplicate_ip")
			}
			addresses[r.Address] = len(p.Rows)
		}
		p.Rows = append(p.Rows, r)
	}
	for i, id := range b.Delete {
		r := ReservationRow{Source: "delete", Index: i + 1, Action: "delete"}
		if prev, ok := old[id]; ok {
			r.ID, r.MAC, r.Before = id, prev.MAC, prev.Address
			if j, ok := touched[id]; ok {
				p.Rows[j].reject("duplicate_operation")
				r.reject("duplicate_operation")
			}
			touched[id] = len(p.Rows)
		} else {
			r.reject("unknown_id")
		}
		p.Rows = append(p.Rows, r)
	}
	for _, v := range base.entries {
		id := ReservationID(v.MAC)
		if _, ok := touched[id]; ok {
			continue
		}
		r := ReservationRow{Source: "existing", ID: id, MAC: v.MAC, Before: v.Address, Address: v.Address, Action: "unchanged"}
		if b.Mode == "replace" {
			r.Action = "delete"
			r.Address = ""
		}
		p.Rows = append(p.Rows, r)
	}
	base.checkRows(&p, subnet, occupied)
	return p, nil
}

func (base reservationBase) checkRows(p *ReservationPreview, target ReservationSubnet, occupied map[string]string) {
	prefix := netip.MustParsePrefix(target.Address)
	// Preserve existing rows in merge mode when deciding which additions exceed capacity.
	count := 0
	for _, r := range p.Rows {
		if r.Before != "" && r.Action != "delete" {
			count++
		}
	}
	final := []DHCPReservation{}
	p.Valid = true
	for i := range p.Rows {
		r := &p.Rows[i]
		if r.Action == "delete" {
			for _, lease := range base.leases {
				if lease.MAC == r.MAC {
					r.Warning = "lease_retained"
					break
				}
			}
			continue
		}
		if r.Error == "" {
			addr := netip.MustParseAddr(r.Address)
			switch {
			case !usableLANAddress(prefix.Masked(), addr):
				r.reject("outside_or_reserved")
			case addr == prefix.Addr() || r.Address == target.Gateway || base.own[r.Address]:
				r.reject("router_or_gateway")
			case occupied[r.Address] != "" && occupied[r.Address] != r.MAC:
				r.reject("address_occupied")
			}
			for _, lease := range base.leases {
				if lease.Address == r.Address && lease.MAC != r.MAC {
					r.reject("lease_conflict")
				}
				if lease.MAC == r.MAC && lease.Address != r.Address {
					r.Warning = "renew_lease"
				}
			}
			if r.Action == "add" {
				count++
				if count > maxReservations {
					r.reject("reservation_limit")
				}
			}
		}
		if r.Error != "" {
			p.Valid = false
			continue
		}
		final = append(final, DHCPReservation{MAC: r.MAC, Address: r.Address})
	}
	if p.Valid {
		slices.SortFunc(final, func(a, b DHCPReservation) int { return strings.Compare(a.MAC, b.MAC) })
		p.Final = final
	}
}
