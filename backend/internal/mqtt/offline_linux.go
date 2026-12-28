package mqtt

import (
	"encoding/json"
	"os"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/managed"
)

// OfflineInterval reuses the local owner's parser while stopped. No
// worker, probe, connection, credential creation or endpoint replacement.
func OfflineInterval(dir string, raw []byte, seconds int, revision string) ([]byte, string, error) {
	check := revision == "" && seconds == 0
	var cfg saved
	if !check && !revisionRE.MatchString(revision) || json.Unmarshal(raw, &cfg) != nil || !revisionRE.MatchString(cfg.Key) || cfg.Settings.Enabled || cfg.Settings.IntervalSeconds == seconds {
		return nil, "", os.ErrInvalid
	}
	guard, err := managed.OfflineCredential(dir, cfg.Key)
	m := manager{dir: dir}
	if err != nil || m.load() != nil || m.cfg != cfg {
		return nil, "", os.ErrInvalid
	}
	if check {
		return nil, guard, nil
	}
	cfg.Settings.IntervalSeconds = seconds
	cfg.Revision = revision
	if !(Change{Settings: cfg.Settings, Revision: revision}).Valid() {
		return nil, "", os.ErrInvalid
	}
	body, err := json.Marshal(cfg)
	return append(body, '\n'), guard, err
}
