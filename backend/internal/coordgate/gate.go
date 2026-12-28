// Package coordgate exposes only journal presence to existing writers.
// Only the local coordinator can interpret its private contents.
package coordgate

import (
	"errors"
	"os"
)

// Pending is outside the private agent and API trees. Both sandboxes
// can stat this root-owned path without reading the recovery plan.
const Pending = "/var/lib/debian-router-coordinator.pending"

// Blocked is checked under the relevant owner's lock. Unknown paths,
// dangling links and unreadable metadata are all treated as pending.
func Blocked() bool {
	_, err := os.Lstat(Pending)
	return !errors.Is(err, os.ErrNotExist)
}
