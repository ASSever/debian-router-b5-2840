package ddns

import (
	"encoding/json"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/managed"
	"os"
	"reflect"
)

// OfflineInterval reuses the local owner's parser while stopped. No
// worker, probe, connection, credential creation or endpoint replacement.
func OfflineInterval(dir string, raw []byte, id string, seconds int, revision string) ([]byte, string, error) {
	check := revision == "" && id == "" && seconds == 0
	var cfg settings
	if !check && !keyPattern.MatchString(revision) || json.Unmarshal(raw, &cfg) != nil || len(cfg.Profiles) > 6 || !keyPattern.MatchString(cfg.Revision) {
		return nil, "", os.ErrInvalid
	}
	seen := map[string]bool{}
	guard := ""
	for i := range cfg.Profiles {
		p := &cfg.Profiles[i]
		if p.Enabled || !p.valid() || seen[p.ID] {
			return nil, "", os.ErrInvalid
		}
		seen[p.ID] = true
		if p.Key != "" {
			if !keyPattern.MatchString(p.Key) {
				return nil, "", os.ErrInvalid
			}
			fingerprint, err := managed.OfflineCredential(dir, p.Key)
			if err != nil {
				return nil, "", os.ErrInvalid
			}
			guard += fingerprint
		}
		if p.ID == id {
			if p.IntervalSeconds == seconds {
				return nil, "", os.ErrInvalid
			}
			p.IntervalSeconds = seconds
			if !p.valid() {
				return nil, "", os.ErrInvalid
			}
		}
	}
	m := manager{dir: dir}
	loaded, err := m.read()
	var actual settings
	if err != nil || !check && !seen[id] || json.Unmarshal(raw, &actual) != nil || !reflect.DeepEqual(actual, loaded) {
		return nil, "", os.ErrInvalid
	}
	if check {
		return nil, guard, nil
	}
	cfg.Revision = revision
	body, err := json.Marshal(cfg)
	return append(body, '\n'), guard, err
}
