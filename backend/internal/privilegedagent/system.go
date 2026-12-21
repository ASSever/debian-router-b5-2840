package privilegedagent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

type SystemInfo struct {
	AgentVersion string    `json:"agent_version"`
	APIVersion   string    `json:"api_version,omitempty"`
	Debian       string    `json:"debian"`
	Kernel       string    `json:"kernel"`
	BootID       string    `json:"boot_id"`
	Uptime       int64     `json:"uptime_seconds"`
	Clock        time.Time `json:"clock"`
	Hostname     string    `json:"hostname"`
	Zone         string    `json:"zone"`
	NTP          bool      `json:"ntp"`
	Synced       bool      `json:"synchronized"`
	Updates      *int      `json:"updates"`
	Revision     string    `json:"revision"`
	Pending      bool      `json:"pending"`
	Rebooting    bool      `json:"rebooting"`
	Allowed      string    `json:"allowed"`
}
type SystemChange struct {
	Action   string `json:"action"`
	Value    string `json:"value"`
	Revision string `json:"revision"`
}

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var zoneName = regexp.MustCompile("^[A-Za-z][A-Za-z_+-]*/[A-Za-z][A-Za-z_+-]*(/[A-Za-z][A-Za-z_+-]*)?$")

func validZone(zone string) bool {
	if zone == "UTC" || zone == "Etc/UTC" {
		return true
	}
	if len(zone) > 64 || !zoneName.MatchString(zone) || strings.HasPrefix(zone, "posix/") || strings.HasPrefix(zone, "right/") {
		return false
	}
	_, err := time.LoadLocation(zone)
	return err == nil
}

func (c SystemChange) Valid() bool {
	if len(c.Revision) != 64 || strings.Trim(c.Revision, "0123456789abcdef") != "" {
		return false
	}
	switch c.Action {
	case "hostname":
		return label.MatchString(c.Value) && c.Value != "localhost" && strings.Trim(c.Value, "0123456789") != "" && net.ParseIP(c.Value) == nil
	case "timezone":
		return validZone(c.Value)
	case "ntp":
		return c.Value == "yes" || c.Value == "no"
	case "reboot":
		return c.Value == ""
	}
	return false
}

const permitFile = "/run/debian-router-agent/system-allow"

var restarting atomic.Bool
var updateCache struct {
	sync.Mutex
	until time.Time
	count *int
}

// Query the local APT index only. Missing data is distinct from zero upgrades.
func localUpdates(ctx context.Context) *int {
	updateCache.Lock()
	defer updateCache.Unlock()
	if time.Now().Before(updateCache.until) {
		return updateCache.count
	}
	updateCache.until = time.Now().Add(5 * time.Minute)
	updateCache.count = nil
	indexes, _ := filepath.Glob("/var/lib/apt/lists/*_Packages*")
	if len(indexes) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/apt", "list", "--upgradable")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	b, err := cmd.Output()
	if err == nil {
		count := strings.Count(string(b), "[upgradable from:")
		updateCache.count = &count
	}
	return updateCache.count
}

func systemText(path string) string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 128 {
		return ""
	}
	return strings.TrimSpace(string(data))
}
func systemPermit(boot string) (string, int64) {
	st, err := os.Lstat(permitFile)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 80 || !rootOwned(st) {
		return "", 0
	}
	if elapsed := time.Since(st.ModTime()); elapsed < 0 || elapsed > 5*time.Minute {
		return "", 0
	}
	for _, action := range []string{"hostname", "timezone", "ntp", "reboot"} {
		if systemText(permitFile) == boot+" "+action {
			return action, st.ModTime().UnixNano()
		}
	}
	return "", 0
}

func systemState(ctx context.Context, m *network.StaticWANManager) *SystemInfo {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	s := &SystemInfo{AgentVersion: systemText(filepath.Join(filepath.Dir(exe), "VERSION")), Debian: systemText("/etc/debian_version"), Kernel: systemText("/proc/sys/kernel/osrelease"), BootID: systemText("/proc/sys/kernel/random/boot_id"), Hostname: systemText("/proc/sys/kernel/hostname")}
	uptime, _, _ := strings.Cut(systemText("/proc/uptime"), " ")
	seconds, err := strconv.ParseFloat(uptime, 64)
	if err != nil || len(s.BootID) != 36 || s.Hostname == "" {
		return nil
	}
	s.Uptime = int64(seconds)
	b, err := exec.CommandContext(ctx, "/usr/bin/timedatectl", "show", "-p", "Timezone", "-p", "NTP", "-p", "NTPSynchronized").Output()
	if err != nil {
		return nil
	}
	props := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(line, "=")
		props[k] = v
	}
	s.Zone = props["Timezone"]
	loc, err := time.LoadLocation(s.Zone)
	if err != nil || s.Zone == "" || props["NTP"] == "" || props["NTPSynchronized"] == "" {
		return nil
	}
	s.Clock = time.Now().In(loc)
	s.NTP = props["NTP"] == "yes"
	s.Synced = props["NTPSynchronized"] == "yes"
	s.Pending = m.SystemMaintenanceReady() != nil
	s.Rebooting = restarting.Load()
	var stamp int64
	s.Allowed, stamp = systemPermit(s.BootID)
	s.Revision = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%q %q %q %t %q %d", s.BootID, s.Hostname, s.Zone, s.NTP, s.Allowed, stamp))))
	return s
}

func applySetting(ctx context.Context, action, value string) error {
	switch action {
	case "hostname":
		return exec.CommandContext(ctx, "/usr/bin/hostnamectl", "--no-ask-password", "--static", "hostname", value).Run()
	case "timezone":
		return exec.CommandContext(ctx, "/usr/bin/timedatectl", "--no-ask-password", "set-timezone", value).Run()
	case "ntp":
		return exec.CommandContext(ctx, "/usr/bin/timedatectl", "--no-ask-password", "set-ntp", value).Run()
	}
	return os.ErrInvalid
}
func (s *SystemInfo) valueFor(action string) string {
	switch action {
	case "hostname":
		return s.Hostname
	case "timezone":
		return s.Zone
	case "ntp":
		if s.NTP {
			return "yes"
		}
		return "no"
	}
	return ""
}

func delayedReboot(m *network.StaticWANManager, boot string) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	err := m.WithSystemMaintenance(func() error {
		if boot != systemText("/proc/sys/kernel/random/boot_id") {
			return os.ErrInvalid
		}
		return exec.CommandContext(ctx, "/usr/bin/systemctl", "--no-block", "reboot").Run()
	})
	if err != nil {
		restarting.Store(false)
		log.Print("system reboot canceled or failed")
		return
	}
	log.Print("system reboot submitted")
}

func systemRequest(m *network.StaticWANManager, c *SystemChange) Response {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if c == nil {
		s := systemState(ctx, m)
		if s == nil {
			return Response{Error: "unavailable"}
		}
		s.Updates = localUpdates(ctx)
		return Response{System: s}
	}
	if !c.Valid() {
		return Response{Error: "invalid_system_change"}
	}
	result := Response{Error: "system_busy"}
	err := m.WithSystemMaintenance(func() error {
		s := systemState(ctx, m)
		if s == nil {
			return os.ErrInvalid
		}
		if s.Pending || s.Rebooting {
			return nil
		}
		if s.Revision != c.Revision {
			result.Error = "system_changed"
			return nil
		}
		if s.Allowed != c.Action || os.Remove(permitFile) != nil {
			result.Error = "system_locked"
			return nil
		}
		if c.Action == "reboot" {
			if !restarting.CompareAndSwap(false, true) {
				return nil
			}
			s.Rebooting = true
			s.Allowed = ""
			time.AfterFunc(4*time.Second, func() { delayedReboot(m, s.BootID) })
			result = Response{System: s}
			return nil
		}
		previous := s.valueFor(c.Action)
		if previous != c.Value {
			_ = applySetting(ctx, c.Action, c.Value)
		}
		after := systemState(ctx, m)
		if after != nil && after.valueFor(c.Action) == c.Value {
			result = Response{System: after}
			return nil
		}
		restore, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = applySetting(restore, c.Action, previous)
		check := systemState(restore, m)
		result.Error = "system_restore_failed"
		if check != nil && check.valueFor(c.Action) == previous {
			result.Error = "system_rolled_back"
		}
		return nil
	})
	if err != nil {
		return Response{Error: "system_busy"}
	}
	return result
}
