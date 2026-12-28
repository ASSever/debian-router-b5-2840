package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const trialUnits = "/etc/systemd/system"
const trialWants = trialUnits + "/multi-user.target.wants"
const trialAPI = "/opt/debian-router-b5-2840/current/router-api"

func newTrialSystem() *trialSystem {
	return &trialSystem{now: trialNow, available: trialAvailable, arm: installTrialUnits, ready: checkTrialUnits, disarm: removeTrialUnits}
}

func trialCommand(name string, args ...string) (string, error) {
	ctx, done := context.WithTimeout(context.Background(), 8*time.Second)
	defer done()
	cmd := exec.CommandContext(ctx, "/usr/bin/"+name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C", "SYSTEMD_PAGER=cat"}
	out, err := cmd.Output()
	if err != nil {
		return "", errCoordRecovery
	}
	return strings.TrimSpace(string(out)), nil
}

func trialName(id string) string { return "debian-router-trial-" + id }

func trialAvailable(id string) error {
	for _, dir := range []string{trialUnits, trialWants} {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return errCoordRecovery
		}
	}
	n := trialName(id)
	for _, file := range []string{n + ".service", n + ".timer"} {
		if _, err := os.Lstat(filepath.Join(trialUnits, file)); !errors.Is(err, os.ErrNotExist) {
			return errCoordRecovery
		}
		if state, err := trialCommand("systemctl", "show", "-P", "LoadState", file); err != nil || state != "not-found" {
			return errCoordRecovery
		}
	}
	if _, err := os.Lstat(filepath.Join(trialWants, n+".service")); !errors.Is(err, os.ErrNotExist) {
		return errCoordRecovery
	}
	return nil
}

func recoveryCommand(j coordJournal) string {
	mode := "trial"
	if j.Services {
		mode = "services"
	}
	if j.Foundation {
		mode = "foundation"
		if j.File != nil {
			mode = "file"
		}
	}
	return trialAPI + " config-rehearsal " + mode + " recover " + j.ID
}

func trialUnitText(j coordJournal) (string, string) {
	service := `[Unit]
Description=Recover pending Debian Router configuration trial
After=local-fs.target
Before=debian-router-agent.service debian-router-api.service
StartLimitIntervalSec=0

[Service]
Type=oneshot
User=root
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/var/lib /etc/systemd/system
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
LimitCORE=0
Restart=on-failure
RestartPreventExitStatus=1
RestartSec=2s
TimeoutStartSec=45s
ExecStart=` + recoveryCommand(j) + "\n"
	if j.Foundation {
		service = strings.Replace(service, "User=root", "User=root\nSupplementaryGroups=debian-router-agent", 1)
		service = strings.Replace(service, "After=local-fs.target", "After=local-fs.target systemd-networkd.service debian-router-management.service", 1)
		service = strings.Replace(service, "ReadWritePaths=/var/lib /etc/systemd/system", "ReadWritePaths=/var/lib /etc/systemd/system /etc/systemd/network /run/lock", 1)
		service = strings.Replace(service, "RestrictAddressFamilies=AF_UNIX", "RestrictAddressFamilies=AF_UNIX AF_NETLINK", 1)
		// This worker runs before the agent (which usually creates the
		// installer lock). Retry an unreadable journal without relaxing it.
		service = strings.Replace(service, "RestartPreventExitStatus=1\nRestartSec=2s", "RestartSec=5s", 1)
		service = strings.Replace(service, "TimeoutStartSec=45s", "TimeoutStartSec=90s\nExecStartPre=/bin/sh -c 'echo \"f /run/lock/debian-router-install.lock 0600 root root -\" | /usr/bin/systemd-tmpfiles --create -'", 1)
	}
	if j.Services || j.File != nil {
		service = strings.Replace(service, "Before=debian-router-agent.service debian-router-api.service", "Before=debian-router-agent.service debian-router-api.service debian-router-monitor.service debian-router-ddns.service debian-router-mqtt.service debian-router-zapret.service debian-router-sing-box.service", 1)
		if j.Services {
			service = strings.Replace(service, "ReadWritePaths=/var/lib /etc/systemd/system", "ReadWritePaths=/var/lib /etc/systemd/system /run/lock -/etc/debian-router-b5-2840/zapret", 1)
		}
		service = strings.Replace(service, "CapabilityBoundingSet=CAP_DAC_READ_SEARCH", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER", 1)
		service = strings.Replace(service, "RestartPreventExitStatus=1\nRestartSec=2s", "RestartSec=5s", 1)
		service = strings.Replace(service, "TimeoutStartSec=45s", "TimeoutStartSec=60s\nExecStartPre=/bin/sh -c 'echo \"f /run/lock/debian-router-install.lock 0600 root root -\" | /usr/bin/systemd-tmpfiles --create -'", 1)
	}
	timer := fmt.Sprintf(`[Unit]
Description=Deadline for Debian Router configuration trial

[Timer]
OnBootSec=%dus
AccuracySec=100ms
RandomizedDelaySec=0
Unit=%s.service
`, j.Window.DeadlineUS, trialName(j.ID))
	return service, timer
}

// Publish without replacing a pre-existing object. No path is supplied
// by the journal beyond a validated hexadecimal operation ID.
func publishTrialUnit(path, body string) error {
	f, err := os.CreateTemp(trialUnits, ".trial-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(body)
	if err = errors.Join(err, f.Chmod(0644), f.Sync(), f.Close()); err != nil {
		return err
	}
	if err = os.Link(f.Name(), path); err != nil {
		return err
	}
	if err = os.Remove(f.Name()); err != nil {
		return err
	}
	return syncCoordDir(trialUnits)
}

func installTrialUnits(j coordJournal) error {
	n := trialName(j.ID)
	service, timer := trialUnitText(j)
	path := trialUnits + "/" + n
	if err := publishTrialUnit(path+".service", service); err != nil {
		return err
	}
	if err := publishTrialUnit(path+".timer", timer); err != nil {
		return err
	}
	if err := os.Symlink(path+".service", trialWants+"/"+n+".service"); err != nil {
		return err
	}
	if err := syncCoordDir(trialWants); err != nil {
		return err
	}
	if _, err := trialCommand("systemctl", "daemon-reload"); err != nil {
		return err
	}
	_, err := trialCommand("systemctl", "start", n+".timer")
	return err
}

func ownedTrialUnit(path, expected string, missingOK bool) error {
	info, err := os.Lstat(path)
	if missingOK && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return errCoordRecovery
	}
	if filepath.Dir(path) == trialWants {
		link, err := os.Readlink(path)
		if err != nil || link != expected {
			return errCoordRecovery
		}
		return nil
	}
	if info.Mode() != 0644 || info.Size() != int64(len(expected)) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errCoordRecovery
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != expected {
		return errCoordRecovery
	}
	return nil
}

func trialFiles(j coordJournal, missingOK bool) error {
	path := trialUnits + "/" + trialName(j.ID)
	service, timer := trialUnitText(j)
	return errors.Join(ownedTrialUnit(path+".service", service, missingOK), ownedTrialUnit(path+".timer", timer, missingOK),
		ownedTrialUnit(trialWants+"/"+trialName(j.ID)+".service", path+".service", missingOK))
}

func trialProperties(name string) (map[string]string, error) {
	text, err := trialCommand("systemctl", "show", "--all", "-p", "FragmentPath,DropInPaths,ActiveState,LoadState,SubState,ExecStart,NeedDaemonReload,Unit,Wants,Before", name)
	if err != nil {
		return nil, err
	}
	props := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			props[key] = value
		}
	}
	return props, nil
}

func loadedTrialUnit(props map[string]string, name string) bool {
	return props["LoadState"] == "loaded" && props["FragmentPath"] == trialUnits+"/"+name && props["DropInPaths"] == "" && props["NeedDaemonReload"] == "no"
}

func checkTrialUnits(j coordJournal) error {
	if err := trialFiles(j, false); err != nil {
		return err
	}
	n := trialName(j.ID)
	service, err := trialProperties(n + ".service")
	command := "argv[]=" + recoveryCommand(j) + " ;"
	if err != nil || !loadedTrialUnit(service, n+".service") || service["ActiveState"] != "inactive" || !strings.Contains(service["ExecStart"], command) ||
		!strings.Contains(" "+service["Before"]+" ", " debian-router-agent.service ") || !strings.Contains(" "+service["Before"]+" ", " debian-router-api.service ") {
		return errCoordRecovery
	}
	target, err := trialProperties("multi-user.target")
	if err != nil || !strings.Contains(" "+target["Wants"]+" ", " "+n+".service ") {
		return errCoordRecovery
	}
	timer, err := trialProperties(n + ".timer")
	if err != nil || !loadedTrialUnit(timer, n+".timer") || timer["ActiveState"] != "active" || timer["SubState"] != "waiting" || timer["Unit"] != n+".service" {
		return errCoordRecovery
	}
	// Read PID 1's actual monotonic deadline in microseconds, not a human
	// formatted relative time or the return code of systemctl start.
	path := "/org/freedesktop/systemd1/unit/" + strings.ReplaceAll(n, "-", "_2d") + "_2etimer"
	got, err := trialCommand("busctl", "--system", "get-property", "org.freedesktop.systemd1", path, "org.freedesktop.systemd1.Timer", "NextElapseUSecMonotonic")
	if err != nil || got != fmt.Sprintf("t %d", j.Window.DeadlineUS) {
		return errCoordRecovery
	}
	return nil
}

func removeTrialUnits(j coordJournal) error {
	if err := trialFiles(j, true); err != nil {
		return err
	}
	n := trialName(j.ID)
	timer, err := trialProperties(n + ".timer")
	if err != nil {
		return err
	}
	if timer["ActiveState"] == "active" {
		if !loadedTrialUnit(timer, n+".timer") || trialFiles(j, false) != nil {
			return errCoordRecovery
		}
		if _, err = trialCommand("systemctl", "stop", n+".timer"); err != nil {
			return err
		}
		timer, err = trialProperties(n + ".timer")
	}
	if err != nil || (timer["ActiveState"] != "inactive" && timer["ActiveState"] != "failed") {
		return errCoordRecovery
	}
	// Remove the startup link before the service it references. Any
	// interrupted cleanup can resume from the durable decision.
	for _, file := range []string{trialUnits + "/" + n + ".timer", trialWants + "/" + n + ".service", trialUnits + "/" + n + ".service"} {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := syncCoordDir(filepath.Dir(file)); err != nil {
			return err
		}
	}
	_, err = trialCommand("systemctl", "daemon-reload")
	return err
}
