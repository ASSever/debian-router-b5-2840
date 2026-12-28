package privilegedagent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/sqm"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/wifiap"
)

var ErrGenerationChanged = errors.New("profile generation unavailable")

type generations struct {
	Proxy  string `json:"proxy,omitempty"`
	Zapret string `json:"zapret,omitempty"`
}

func profileLinks() (generations, error) {
	var result generations
	if _, err := os.Lstat("/" + proxyBackupDir + "/pending"); !errors.Is(err, os.ErrNotExist) {
		return result, ErrGenerationChanged
	}
	for _, p := range backupProfiles {
		path := "/" + p.dir + "/" + p.link
		target, err := os.Readlink(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if p.link == "current" && filepath.Dir(target) == filepath.Dir(path) {
			target = filepath.Base(target)
		}
		if err != nil || !p.pattern.MatchString(target) {
			return result, ErrGenerationChanged
		}
		if p.dir == proxyBackupDir {
			result.Proxy = target
		} else {
			result.Zapret = target
		}
	}
	return result, nil
}

// Running PIDs, failures, timestamps and invocation IDs do not describe
// boot policy. A disabled service can still own a saved profile.
func servicePolicy(entries []RegistryEntry, links generations) ([]byte, error) {
	policy := map[string]string{}
	for _, entry := range entries {
		if entry.State == "unavailable" || entry.ID == "" || policy[entry.ID] != "" {
			return nil, ErrGenerationChanged
		}
		if !entry.Installed {
			policy[entry.ID] = "missing"
		} else {
			if entry.Enabled == "unknown" || entry.Enabled == "" {
				return nil, ErrGenerationChanged
			}
			policy[entry.ID] = entry.Enabled
		}
	}
	if len(policy) == 0 {
		return nil, ErrGenerationChanged
	}
	return json.Marshal(struct {
		Enabled map[string]string `json:"enabled"`
		Links   generations       `json:"links"`
	}{policy, links})
}

func runtimeReference(name string, data []byte) ([]byte, error) {
	switch name {
	case "sqm":
		var state struct {
			Profile  sqm.Profile
			Attached bool
		}
		if json.Unmarshal(data, &state) != nil || !state.Profile.Valid() || !state.Attached {
			return nil, ErrGenerationChanged
		}
		return json.Marshal(state.Profile)
	case "wifi":
		var profile wifiap.Profile
		if json.Unmarshal(data, &profile) != nil || len(profile.SSID) < 1 || len(profile.SSID) > 32 || profile.Channel < 1 || profile.Channel > 233 ||
			(profile.Security != "wpa2" && profile.Security != "wpa3") {
			return nil, ErrGenerationChanged
		}
		return json.Marshal(struct {
			SSID     string `json:"ssid"`
			Channel  int    `json:"channel"`
			Security string `json:"security"`
			Wired    bool   `json:"wired"`
		}{profile.SSID, profile.Channel, profile.Security, profile.Wired})
	}
	return nil, ErrGenerationChanged
}

func additionalReferences(ctx context.Context, root *os.Root, links generations) ([]BackupConfig, error) {
	services, err := servicePolicy(registry(ctx), links)
	if err != nil {
		return nil, err
	}
	out := []BackupConfig{{"reference/services.json", services}}
	if raw, err := ReadBackupFile(root, sqm.PresetPath[1:], 128<<10); err == nil {
		if _, err = sqm.ParsePreset(raw); err != nil {
			return nil, ErrGenerationChanged
		}
		out = append(out, BackupConfig{"reference/sqm-preset.json", raw})
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, item := range []struct{ name, path string }{
		{"sqm", "run/debian-router-sqm/state.json"}, {"wifi", "run/debian-router-wifi-ap/state.json"},
	} {
		raw, err := ReadBackupFile(root, item.path, 128<<10)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		data, err := runtimeReference(item.name, raw)
		if err != nil {
			return nil, err
		}
		out = append(out, BackupConfig{"reference/" + item.name + ".json", data})
	}
	return out, nil
}
