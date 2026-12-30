package network

import (
	"encoding/hex"
	"path/filepath"
	"strings"
	"time"
)

const igdFile = "igd-permissions.json"

// The two identities are fixed in the source guard of the isolated LAN.
// No runtime grant, deadline, mark or activation flag belongs to this file.
type IGDPermissions struct {
	ClientA bool `json:"client_a" spec:"разрешать заявки клиента A в изолированной LAN"`
	ClientB bool `json:"client_b" spec:"разрешать заявки клиента B в изолированной LAN"`
}

func (m *StaticWANManager) igdPath() string {
	return filepath.Join(filepath.Dir(m.statePath), igdFile)
}

type IGDChange struct {
	Action   string `json:"action"`
	Revision string `json:"revision"`
	Device   string `json:"device,omitempty"`
	ID       string `json:"id,omitempty"`
	Confirm  bool   `json:"confirm"`
}

func (q IGDChange) Valid() bool {
	if !q.Confirm || len(q.Revision) != 64 {
		return false
	}
	if _, err := hex.DecodeString(q.Revision); err != nil {
		return false
	}
	switch q.Action {
	case "enable", "disable", "reset":
		return q.Device == "" && q.ID == ""
	case "allow", "deny":
		return (q.Device == "a" || q.Device == "b") && q.ID == ""
	case "revoke":
		return q.Device == "" && len(q.ID) == 26 && strings.Trim(q.ID, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == ""
	}
	return false
}

type IGDView struct {
	State       string          `json:"state"`
	Permissions *IGDPermissions `json:"permissions"`
	Revision    string          `json:"revision"`
	Grants      []igdGrant      `json:"grants"`
	Now         time.Time       `json:"now"`
}

func (p *IGDPermissions) allowed(ip string) bool {
	return p != nil && (ip == igdClient && p.ClientA || ip == "192.0.2.11" && p.ClientB)
}
