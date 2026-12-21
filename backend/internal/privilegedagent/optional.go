package privilegedagent

import (
	"context"
	"log"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/managed"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/mqtt"
)

// optionalOperation only starts a stock service after an explicit configuration write.
func optionalOperation(name, manual string, write, test bool, exchange func(context.Context, string) string) (code string) {
	if write {
		defer func() { log.Printf("optional_settings service=%s accepted=%t code=%s", name, code == "", code) }()
	}
	lock, err := os.OpenFile("/run/lock/debian-router-install.lock", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "service_unavailable"
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return "service_busy"
	}
	if _, err = os.Lstat(manual); !os.IsNotExist(err) {
		return "manual_config"
	}
	if !stockUnit(name) {
		return "service_protected"
	}
	unit := "debian-router-" + name + ".service"
	run := "/run/debian-router-" + name
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "-p", "DropInPaths,ActiveState,NeedDaemonReload,UnitFileState,FragmentPath,LoadState", "--", unit).Output()
	if err != nil {
		return "service_unavailable"
	}
	state := map[string]string{}
	for _, line := range strings.Split(string(output), "\n") {
		k, v, _ := strings.Cut(line, "=")
		state[k] = v
	}
	if state["LoadState"] != "loaded" || state["FragmentPath"] != "/etc/systemd/system/"+unit || state["DropInPaths"] != "" || state["NeedDaemonReload"] != "no" {
		return "service_protected"
	}
	inactive := state["ActiveState"] == "inactive"
	disabled := state["UnitFileState"] == "disabled"
	if !inactive && state["ActiveState"] != "active" || !disabled && state["UnitFileState"] != "enabled" {
		return "service_unavailable"
	}
	if !write && inactive {
		if disabled {
			return "not_started"
		}
		return "service_unavailable"
	}
	ctl := func(action string) error {
		return exec.CommandContext(ctx, "/usr/bin/systemctl", "--system", "--no-ask-password", action, "--", unit).Run()
	}
	if write {
		defer func() {
			if code != "" || test {
				if inactive && ctl("stop") != nil {
					code = "restore_failed"
				}
				if disabled && !test && ctl("disable") != nil {
					code = "restore_failed"
				}
			}
		}()
		if disabled && !test && ctl("enable") != nil {
			return "service_unavailable"
		}
		if inactive && ctl("start") != nil {
			return "service_unavailable"
		}
		for i := 0; i < 60; i++ {
			if _, e := os.Stat(run + "/control.sock"); e == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return exchange(ctx, run)
}

func ddnsPanel(c *ddns.Change) Response {
	if c != nil && !c.Valid() {
		return Response{Error: "invalid_settings"}
	}
	p := ddns.Empty()
	code := optionalOperation("ddns", ddns.DefaultConfigPath, c != nil, false, func(ctx context.Context, run string) string {
		if managed.Exchange(ctx, run, c, &p) != nil {
			return "service_unavailable"
		}
		return p.Error
	})
	if c == nil && code == "manual_config" {
		p.Manual = true
		code = ""
	}
	if c == nil && code == "not_started" {
		code = ""
	}
	if code != "" {
		return Response{Error: code}
	}
	return Response{DDNS: &p}
}

func mqttPanel(c *mqtt.Change) Response {
	if c != nil && !c.Valid() {
		return Response{Error: "invalid_settings"}
	}
	p := mqtt.Empty()
	code := optionalOperation("mqtt", mqtt.DefaultConfigPath, c != nil, c != nil && c.Test, func(ctx context.Context, run string) string {
		if managed.Exchange(ctx, run, c, &p) != nil {
			return "service_unavailable"
		}
		return p.Error
	})
	if c == nil && code == "manual_config" {
		p.Manual = true
		code = ""
	}
	if c == nil && code == "not_started" {
		code = ""
	}
	if code != "" {
		return Response{Error: code}
	}
	return Response{MQTT: &p}
}
