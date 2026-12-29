package vpn

import (
	"maps"
	"os"
	"slices"
	"strings"
)

// CheckOfflinePair only selects already provisioned generations of
// the same local identity. Changing a key or a peer is a separate action.
func CheckOfflinePair(client bool, from, to string) error {
	if !id.MatchString(from) || !id.MatchString(to) || from == to {
		return invalid
	}
	if StartupPending() {
		return conflict
	}
	name := serverName
	if client {
		name = clientName
	}
	if _, err := os.Lstat("/sys/class/net/" + name); !os.IsNotExist(err) {
		return conflict
	}
	if client {
		a, err := loadClient(from)
		if err != nil {
			return invalid
		}
		b, err := loadClient(to)
		if err != nil {
			return invalid
		}
		if a.Profile.Selected != b.Profile.Selected {
			tables, err := command(nil, nft, "list", "tables")
			p, readErr := readPolicy(GuardPath)
			if err != nil || readErr != nil || p != (bootPolicy{}) || hasTable(tables, holdTable) || strings.Contains(tables, "table inet "+guardTable+"\n") {
				return conflict
			}
		}
		_, left, err := parseClient(a.Config, a.Profile.Selected)
		if err != nil {
			return invalid
		}
		_, right, err := parseClient(b.Config, b.Profile.Selected)
		if err != nil || left != right || a.Profile.Endpoint != b.Profile.Endpoint {
			return invalid
		}
		return nil
	}
	a, err := load(root, from)
	if err != nil {
		return invalid
	}
	b, err := load(root, to)
	if err != nil || a.Key != b.Key || !maps.Equal(a.Secrets, b.Secrets) || !slices.Equal(a.Peers, b.Peers) {
		return invalid
	}
	_, err = privateKey(a.Key)
	return err
}
