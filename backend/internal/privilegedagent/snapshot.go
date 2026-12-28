package privilegedagent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/mqtt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

// These are reference data, never paths that the legacy restore worker can write.
var referenceFiles = []string{"reference/roles.json", "reference/system.json", "reference/wireguard.json", "reference/ddns.json", "reference/mqtt.json", "reference/monitor.json"}

var serviceReferences = []string{"reference/services.json", "reference/sqm.json", "reference/sqm-preset.json", "reference/wifi.json", "reference/schedule.json", "reference/tls.json"}

func IsTransferReference(name string) bool {
	switch name {
	case "reference/pppoe.json", "reference/subscription.json", "reference/proxy.json", "reference/credentials.json":
		return true
	}
	return false
}
func IsSnapshotReference(name string) bool {
	return slices.Contains(referenceFiles, name) || IsServiceReference(name) || IsTransferReference(name)
}
func IsServiceReference(name string) bool { return slices.Contains(serviceReferences, name) }

// Read only fixed settings files belonging to DynamicUser services. The agent
// has no DAC capabilities. Do not follow /var/lib aliases or credential references.
func SnapshotSettings(out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("root required")
	}
	root, err := os.OpenRoot("/var/lib/private")
	if err != nil {
		return err
	}
	defer root.Close()
	var files []BackupConfig
	for _, item := range []struct{ name, file string }{{"monitor", "ui.json"}, {"mqtt", "settings.json"}, {"ddns", "profiles.json"}} {
		data, err := ReadBackupFile(root, "debian-router-"+item.name+"/"+item.file, 128<<10)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		data, err = serviceReference(item.name, data)
		if err != nil {
			return errors.New("invalid service configuration")
		}
		files = append(files, BackupConfig{Name: "reference/" + item.name + ".json", Data: data})
	}
	return json.NewEncoder(out).Encode(files)
}

// Decode into the public types so credential references and unknown fields
// can never become part of a reference file.
func serviceReference(service string, data []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) == 0 {
		return nil, ErrGenerationChanged
	}
	var view any
	switch service {
	case "monitor":
		if fields["interval_seconds"] == nil || fields["targets"] == nil {
			return nil, ErrGenerationChanged
		}
		view = &monitor.Config{}
	case "ddns":
		if fields["Revision"] == nil || fields["Profiles"] == nil {
			return nil, ErrGenerationChanged
		}
		view = &struct {
			Revision string
			Profiles []ddns.Profile
		}{}
	case "mqtt":
		if fields["Revision"] == nil || fields["Settings"] == nil {
			return nil, ErrGenerationChanged
		}
		view = &struct {
			Revision string
			Settings mqtt.Settings
		}{}
	default:
		return nil, errors.New("unknown service")
	}
	if err := json.Unmarshal(data, view); err != nil {
		return nil, err
	}
	return json.Marshal(view)
}

func roleReference(data []byte) ([]byte, error) {
	mapping, err := roles.ParseSnapshot(data)
	if err != nil {
		return nil, err
	}
	return json.Marshal(mapping)
}

func captureConfiguration() ([]BackupConfig, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	release, err := proxy.LockSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	return readConfiguration(ctx)
}

func readConfiguration(ctx context.Context) ([]BackupConfig, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return readConfigurationWith(ctx, exe)
}

func readConfigurationWith(ctx context.Context, exe string) ([]BackupConfig, error) {
	files, err := configurationInputs(ctx, exe)
	if err != nil {
		return nil, err
	}
	if err := validateLiveBackup(ctx, files); err != nil {
		return nil, err
	}
	return files, nil
}

func configurationInputs(ctx context.Context, exe string) ([]BackupConfig, error) {
	start, err := profileLinks()
	if err != nil {
		return nil, err
	}
	files, err := readBackupConfigs("/")
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--pipe", "--collect", "--wait",
		"-p", "RuntimeMaxSec=4s", "-p", "ProtectSystem=strict", "-p", "PrivateNetwork=yes", "-p", "ProtectHome=yes",
		"-p", "NoNewPrivileges=yes", "-p", "LimitCORE=0", "-p", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
		"--", exe, "snapshot-settings")
	raw, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var refs []BackupConfig
	if err = json.Unmarshal(raw, &refs); err != nil {
		return nil, err
	}
	keyless, err := vpn.SnapshotConfiguration()
	if err != nil {
		return nil, err
	}
	refs = append(refs, BackupConfig{"reference/wireguard.json", keyless})
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := ReadBackupFile(root, "etc/debian-router-roles.json", 16384)
	if err == nil {
		data, err = roleReference(data)
		if err != nil {
			return nil, err
		}
		refs = append(refs, BackupConfig{"reference/roles.json", data})
	} else if errors.Is(err, os.ErrNotExist) {
		data, err = json.Marshal(roles.LegacyB5())
		if err != nil {
			return nil, err
		}
		refs = append(refs, BackupConfig{"reference/roles.json", data})
	} else {
		return nil, err
	}
	extra, err := additionalReferences(ctx, root, start)
	if err != nil {
		return nil, err
	}
	refs = append(refs, extra...)
	name, err := os.Hostname()
	if err != nil {
		return nil, err
	}
	clock, err := exec.CommandContext(ctx, "/usr/bin/timedatectl", "show", "-p", "Timezone", "-p", "NTP").Output()
	if err != nil || len(clock) == 0 {
		return nil, errors.New("time settings unavailable")
	}
	system, err := json.Marshal(map[string]string{"hostname": name, "clock": string(clock), "release": systemText(filepath.Join(filepath.Dir(exe), "VERSION"))})
	if err != nil {
		return nil, err
	}
	refs = append(refs, BackupConfig{"reference/system.json", system})
	files = append(files, refs...)
	if last, err := profileLinks(); err != nil || start != last {
		return nil, ErrGenerationChanged
	}
	return files, nil
}
