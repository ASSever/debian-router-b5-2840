package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const lanLeaseFile = "/var/lib/debian-router-lan/leases/dnsmasq.leases"
const maxLANLeaseFileBytes = 256 << 10
const LANDHCPLeaseResponseLimit = 2 << 20

var ErrLANDHCPLeasesUnavailable = errors.New("lan_dhcp_leases_unavailable")

type LANDHCPLease struct {
	Address   string `json:"address"`
	MAC       string `json:"mac"`
	ClientID  string `json:"client_id,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
	ExpiresAt *int64 `json:"expires_at"` // Unix seconds, or null for an infinite lease.
}

type LANDHCPLeases struct {
	Entries         []LANDHCPLease `json:"entries"`
	ObservedAt      time.Time      `json:"observed_at"`
	SourceUpdatedAt *time.Time     `json:"source_updated_at"`
	SkippedRows     int            `json:"skipped_rows"`
}

func (m *StaticWANManager) LANDHCPLeases(ctx context.Context) (LANDHCPLeases, error) {
	// The lease directory is private to the dnsmasq account. Read as that
	// account without expanding the long-running agent's capabilities.
	output, err := m.run(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--wait", "--pipe", "--collect",
		"--property=Type=oneshot", "--property=TimeoutStartSec=3s",
		"--property=User=nobody", "--property=Group=nogroup", "--property=CapabilityBoundingSet=",
		"--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
		"--property=PrivateTmp=yes", "--property=PrivateNetwork=yes",
		"--", m.executable, "read-lan-dhcp-leases")
	var snapshot LANDHCPLeases
	if err != nil || len(output) >= LANDHCPLeaseResponseLimit || json.Unmarshal([]byte(output), &snapshot) != nil ||
		snapshot.Entries == nil || snapshot.ObservedAt.IsZero() {
		return LANDHCPLeases{}, ErrLANDHCPLeasesUnavailable
	}
	return snapshot, nil
}

func parseLANDHCPLeases(data []byte, now time.Time) ([]LANDHCPLease, int) {
	entries := make([]LANDHCPLease, 0)
	skipped := 0
	for line := range bytes.Lines(data) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		// dnsmasq terminates every row with a newline.
		if line[len(line)-1] != '\n' || len(line) > 1100 {
			skipped++
			continue
		}
		lease, valid := parseLANDHCPLease(line)
		if !valid {
			skipped++
			continue
		}
		if lease.ExpiresAt == nil || *lease.ExpiresAt > now.Unix() {
			entries = append(entries, lease)
		}
	}
	return entries, skipped
}

func parseLANDHCPLease(line []byte) (LANDHCPLease, bool) {
	fields := bytes.Fields(line)
	if len(fields) != 5 {
		return LANDHCPLease{}, false
	}
	expiry, err := strconv.ParseUint(string(fields[0]), 10, 64)
	if err != nil || expiry > 253402300799 {
		return LANDHCPLease{}, false
	}
	mac, err := net.ParseMAC(string(fields[1]))
	if err != nil || len(mac) != 6 {
		return LANDHCPLease{}, false
	}
	ip, err := netip.ParseAddr(string(fields[2]))
	if err != nil || !isUsableIPv4(ip) {
		return LANDHCPLease{}, false
	}
	entry := LANDHCPLease{Address: ip.String(), MAC: mac.String()}
	if expiry != 0 {
		epoch := int64(expiry)
		entry.ExpiresAt = &epoch
	}
	if name := string(fields[3]); name != "*" {
		if len(name) > 253 || strings.ContainsFunc(name, func(ch rune) bool {
			return !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' ||
				ch >= '0' && ch <= '9' || ch == '-' || ch == '_' || ch == '.')
		}) {
			return LANDHCPLease{}, false
		}
		entry.Hostname = name
	}
	if id := string(fields[4]); id != "*" {
		if len(id) > 764 {
			return LANDHCPLease{}, false
		}
		for part := range strings.SplitSeq(id, ":") {
			if _, err := strconv.ParseUint(part, 16, 8); err != nil || len(part) != 2 {
				return LANDHCPLease{}, false
			}
		}
		entry.ClientID = strings.ToLower(id)
	}
	return entry, true
}
