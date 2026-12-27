package privilegedagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

const RestoreLAN = "etc/systemd/network/20-lan.network"
const RestoreMonitor = "etc/debian-router-b5-2840/monitor.json"
const restorePermit = "/var/lib/debian-router-agent/restore-allow"

var planPattern = regexp.MustCompile("^[A-Z2-7]{26}$")
var errPolicy = errors.New("restore policy rejected")

func networkFile(name string) bool {
	return strings.HasPrefix(name, "etc/systemd/network/") || strings.HasPrefix(name, restoreState+"/")
}

// Include missing dependencies in the comparison. A selected LAN profile
// cannot silently rely on different DNS, VLAN, WAN, routing or firewall state.
func networkFiles(files []BackupConfig) map[string][]byte {
	result := map[string][]byte{}
	for _, f := range files {
		if networkFile(f.Name) {
			result[f.Name] = f.Data
		}
	}
	return result
}
func RestoreBase(files []BackupConfig) string {
	state := networkFiles(files)
	for _, f := range files {
		if f.Name == RestoreMonitor {
			state[f.Name] = f.Data
		}
	}
	data, _ := json.Marshal(state)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
func poolChange(old, next []byte) bool {
	a, e := network.ParseManagedLAN(old)
	b, err := network.ParseManagedLAN(next)
	if e != nil || err != nil || a == nil || b == nil || a.Bridge != nil || bytes.Equal(old, next) {
		return false
	}
	if a.DHCP != nil && a.DHCP.Enabled != nil && !*a.DHCP.Enabled {
		return false
	}
	a.PoolStart = b.PoolStart
	a.PoolEnd = b.PoolEnd
	return reflect.DeepEqual(a, b)
}

// This release does not change management addressing or reinterpret existing reservations.
func CheckPool(current, archived []BackupConfig) (int, bool) {
	live, want := networkFiles(current), networkFiles(archived)
	changes := 0
	for k, v := range live {
		if other, ok := want[k]; !ok || !bytes.Equal(other, v) {
			changes++
		}
	}
	for k := range want {
		if _, ok := live[k]; !ok {
			changes++
		}
	}
	return changes, changes == 1 && len(live["etc/systemd/network/10-wan.network"]) > 0 && len(live[restoreState+"/firewall.json"]) > 0 && len(live["etc/systemd/network/20-router-dhcp.hosts"]) == 0 && poolChange(live[RestoreLAN], want[RestoreLAN])
}

func consumeRestorePermit(plan string) error {
	boot, err := network.CurrentRestoreBoot()
	st, e := os.Lstat(restorePermit)
	if err != nil || e != nil || !planPattern.MatchString(plan) || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !rootOwned(st) || st.Size() > 96 {
		return errPolicy
	}
	if elapsed := time.Since(st.ModTime()); elapsed < 0 || elapsed > 5*time.Minute || systemText(restorePermit) != boot+" "+plan {
		return errPolicy
	}
	return os.Remove(restorePermit)
}

// Recheck live inputs under the install and network locks. The unprivileged
// process cannot request legacy arbitrary file replacement via this worker.
func authorizeRestore(request RestoreRequest) error {
	current, err := readBackupConfigs("/")
	if err != nil || RestoreBase(current) != request.Expected {
		return errPolicy
	}
	var pool, mon bool
	for _, f := range request.Configs {
		switch f.Name {
		case RestoreMonitor:
			if mon || monitor.ValidateBackup(f.Data) != nil {
				return errPolicy
			}
			mon = true
		case RestoreLAN:
			if pool {
				return errPolicy
			}
			pool = true
			live := networkFiles(current)
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			if network.CheckSelectedProfiles(ctx, live) != nil {
				return errPolicy
			}
			live[RestoreLAN] = f.Data
			var proposed []BackupConfig
			for name, data := range live {
				proposed = append(proposed, BackupConfig{Name: name, Data: data})
			}
			if _, ok := CheckPool(current, proposed); !ok {
				return errPolicy
			}
		default:
			return errPolicy
		}
	}
	if pool {
		return consumeRestorePermit(request.Plan)
	}
	return nil
}
