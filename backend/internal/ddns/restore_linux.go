package ddns

import (
	"encoding/json"
	"os"
)

// RestoreDisabled builds an initial owner file, never a secret or an
// activation. Existing targets and configured accounts use other paths.
func RestoreDisabled(profiles []Profile, revision string) ([]byte, error) {
	if len(profiles) == 0 || len(profiles) > 6 || !keyPattern.MatchString(revision) {
		return nil, os.ErrInvalid
	}
	next := settings{Revision: revision}
	ids, records := map[string]bool{}, map[string]bool{}
	for _, p := range profiles {
		key := p.Record + "\x00" + p.Type
		if p.Enabled || !p.valid() || ids[p.ID] || records[key] {
			return nil, os.ErrInvalid
		}
		ids[p.ID], records[key] = true, true
		next.Profiles = append(next.Profiles, savedProfile{Profile: p})
	}
	return json.Marshal(next)
}
