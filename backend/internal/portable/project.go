package portable

import "github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"

// Projection is diagnostic metadata around a file. It cannot be submitted
// as a file, and it makes no claim that a draft was applied.
type Projection struct {
	Document Document `json:"document"`
	Unmapped []string `json:"unmapped"`
}

func FromDesired(raw []byte) (Projection, error) {
	var old desiredstate.Document
	if err := decodeStrict(raw, &old); err != nil {
		return Projection{}, err
	}
	return Project(old)
}

func optional[T any](v T, empty bool) *T {
	if empty {
		return nil
	}
	return &v
}

func Project(old desiredstate.Document) (Projection, error) {
	if err := old.Validate(); err != nil {
		return Projection{}, issue("$", err.Error())
	}
	result := Projection{Document: Empty(), Unmapped: []string{}}
	sections := &result.Document.Sections
	if old.WAN.Mode == desiredstate.WANUnknown {
		result.Unmapped = append(result.Unmapped, "wan.unknown")
	} else {
		w := &WAN{Port: "wan", Mode: string(old.WAN.Mode)}
		if s := old.WAN.Static; s != nil {
			w.Static = &Static{Address: s.Address, Gateway: s.Gateway, DNS: s.DNS}
		}
		if old.WAN.Credentials != "" {
			ref := string(old.WAN.Credentials)
			w.Credentials = &ref
		}
		sections.WAN = w
	}
	if old.LAN != nil {
		src := old.LAN.Settings
		if src.Bridge != nil {
			// Old bridge members are machine-specific names. Do not silently
			// turn a bridge (with or without VLANs) into a regular LAN.
			result.Unmapped = append(result.Unmapped, "lan.bridge.requires_port_mapping")
		} else {
			l := &LAN{Port: "lan", Uplink: old.LAN.Uplink, Address: src.Address, PoolStart: src.PoolStart, PoolEnd: src.PoolEnd}
			if s := src.DHCP; s != nil {
				l.DHCP = &DHCP{Enabled: *s.Enabled, LeaseSeconds: s.LeaseSeconds, Gateway: optional(s.Gateway, s.Gateway == ""), Domain: optional(s.Domain, s.Domain == ""), DNS: optional(s.DNS, s.DNS == nil), NTP: optional(s.NTP, s.NTP == nil)}
			}
			sections.LAN = l
		}
	}
	if old.Proxy != "" {
		sections.Proxy = &Proxy{Subscription: string(old.Proxy)}
	}
	if err := result.Document.Validate(); err != nil {
		return Projection{}, err
	}
	return result, nil
}
