package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/mqtt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/sqm"
)

// The journal contains typed owner IDs, never caller-selected paths.
const zapDir = "/etc/debian-router-b5-2840/zapret"
const serviceAgentDir = "/var/lib/debian-router-agent"
const privateService = "/var/lib/private/debian-router-"

func servicePath(kind string) string {
	switch kind {
	case "schedule":
		return filepath.Join(apiPrivateDir, scheduleFile)
	case "monitor":
		return privateService + "monitor/ui.json"
	case "mqtt":
		return privateService + "mqtt/settings.json"
	case "ddns":
		return privateService + "ddns/profiles.json"
	case "sqm":
		return sqm.PresetPath
	case "proxy":
		return serviceAgentDir + "/proxy-routing/active"
	case "zapret":
		return zapDir + "/current"
	case "vpn":
		return serviceAgentDir + "/vpn/active"
	case "vpn-client":
		return serviceAgentDir + "/vpn-client/active"
	}
	return ""
}

type serviceValue struct {
	Exists   bool
	UID, GID int
	Data     []byte
	Link     string
}

func (v serviceValue) equal(w serviceValue) bool {
	return v.Exists == w.Exists && v.UID == w.UID && v.GID == w.GID && v.Link == w.Link && bytes.Equal(v.Data, w.Data)
}

type servicePart struct {
	Kind          string
	Device        devices.Key
	Batch         []devices.Key `json:",omitempty"`
	Before, After serviceValue
	Dependency    string
}

func (p servicePart) pair(undo bool) (serviceValue, serviceValue) {
	if undo {
		return p.After, p.Before
	}
	return p.Before, p.After
}

func serviceAccess(path string, dynamic, required bool) (serviceValue, error) {
	var v serviceValue
	dir := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || resolved != dir {
		return v, os.ErrPermission
	}
	d, err := os.Lstat(dir)
	if err != nil || d.Mode() != os.ModeDir|0700 {
		return v, os.ErrPermission
	}
	st := d.Sys().(*syscall.Stat_t)
	v.UID, v.GID = int(st.Uid), int(st.Gid)
	if dynamic {
		// With id-mapped mounts systemd exposes nobody outside the unit.
		if (v.UID != 65534 && (v.UID < 61184 || v.UID > 65519)) || v.UID != v.GID {
			return v, os.ErrPermission
		}
	} else if v.UID != 0 {
		return v, os.ErrPermission
	}
	f, err := os.Lstat(path)
	if !required && errors.Is(err, os.ErrNotExist) {
		return v, nil
	}
	if err != nil || f.Mode() != 0600 {
		return v, os.ErrPermission
	}
	fs := f.Sys().(*syscall.Stat_t)
	if fs.Nlink != 1 || fs.Uid != st.Uid || dynamic && fs.Gid != st.Gid {
		return v, os.ErrPermission
	}
	v.Exists = true
	v.GID = int(fs.Gid)
	return v, nil
}

func serviceFile(kind string) (serviceValue, error) {
	path := servicePath(kind)
	if path == "" {
		return serviceValue{}, os.ErrInvalid
	}
	v, err := serviceAccess(path, strings.HasPrefix(path, privateService), false)
	if err != nil || !v.Exists {
		return v, err
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return v, err
	}
	defer root.Close()
	v.Data, err = privilegedagent.ReadBackupFile(root, filepath.Base(path), 128<<10)
	if err != nil || !validServiceJSON(v.Data) {
		return v, os.ErrInvalid
	}
	return v, nil
}

func (s *serviceImage) planFile(kind string, in serviceInput) error {
	p := servicePart{Kind: kind}
	path := servicePath(kind)
	var err error
	p.Before, err = serviceFile(kind)
	if err != nil {
		return err
	}
	p.After = p.Before
	p.After.Exists = true
	previous := p.Before.Data
	rev := digestJSON([]any{kind, s.Sequence, p.Before, in})[:32]
	if kind == "monitor" || kind == "ddns" || kind == "mqtt" {
		if _, e := os.Lstat("/etc/debian-router-b5-2840/" + kind + ".json"); !errors.Is(e, os.ErrNotExist) {
			return os.ErrInvalid
		}
	}
	switch kind {
	case "schedule":
		a := archiveSchedule{Revision: rev, Hours: in.Schedule.Hours, Keep: in.Schedule.Keep, MiB: in.Schedule.MiB}
		if !a.valid() {
			return os.ErrInvalid
		}
		old := archiveSchedule{Hours: 24, Keep: 7, MiB: 128}
		if p.Before.Exists && (strictServiceJSON(previous, &old) != nil || !old.valid() || old.Revision == "" || old.Enabled || old.Recipient != "") {
			return os.ErrInvalid
		}
		if a.Hours == old.Hours && a.Keep == old.Keep && a.MiB == old.MiB {
			return os.ErrInvalid
		}
		p.After.Data, err = json.Marshal(a)
	case "monitor":
		var old monitor.Config
		if p.Before.Exists && (strictServiceJSON(previous, &old) != nil || !managedProbe(old)) {
			return os.ErrInvalid
		}
		if !managedProbe(*in.Monitor) {
			return os.ErrInvalid
		}
		p.After.Data, err = json.Marshal(in.Monitor)
	case "ddns":
		if in.disabledDNS != nil {
			if p.Before.Exists || in.DDNS != nil {
				return os.ErrInvalid
			}
			p.After.Data, err = ddns.RestoreDisabled(*in.disabledDNS, rev)
		} else {
			p.After.Data, p.Dependency, err = ddns.OfflineInterval(filepath.Dir(path), previous, in.DDNS.ID, in.DDNS.Interval, rev)
		}
	case "mqtt":
		p.After.Data, p.Dependency, err = mqtt.OfflineInterval(filepath.Dir(path), previous, *in.MQTT, rev)
	case "sqm":
		if p.Before.Exists {
			if _, e := sqm.ParsePreset(previous); e != nil {
				return e
			}
		}
		if !sqm.CheckPreset(*in.SQM) {
			return os.ErrInvalid
		}
		p.After.Data, err = json.Marshal(in.SQM)
	default:
		return os.ErrInvalid
	}
	if err != nil || p.Before.equal(p.After) {
		return os.ErrInvalid
	}
	s.Parts = append(s.Parts, p)
	return nil
}
func managedProbe(config monitor.Config) bool {
	c := monitor.Change{Revision: strings.Repeat("0", 64), Config: config}
	return c.Validate() == nil
}

func (p servicePart) read(ctx context.Context, recovery bool) (serviceValue, error) {
	switch p.Kind {
	case "devices", "panel":
		var current serviceValue
		err := serviceDB(ctx, recovery, func(tx *sql.Tx) error {
			var e error
			current, e = p.databaseValue(ctx, tx)
			return e
		})
		return current, err
	case "proxy", "zapret", "vpn", "vpn-client":
		return readServiceLink(p.Kind)
	case "startup":
		for _, u := range privilegedagent.ConfigurationRegistry(ctx) {
			if u.ID == "monitor" && len(u.Actions) != 0 {
				return serviceValue{Data: []byte(u.Enabled)}, nil
			}
		}
		return serviceValue{}, os.ErrInvalid
	default:
		return serviceFile(p.Kind)
	}
}

func (p servicePart) verifyDependencies(ctx context.Context, value serviceValue) error {
	var guard string
	var err error
	switch p.Kind {
	case "ddns":
		if value.Exists || p.Before.Exists {
			_, guard, err = ddns.OfflineInterval(filepath.Dir(servicePath(p.Kind)), value.Data, "", 0, "")
		}
	case "mqtt":
		_, guard, err = mqtt.OfflineInterval(filepath.Dir(servicePath(p.Kind)), value.Data, 0, "")
	case "proxy", "zapret", "vpn", "vpn-client":
		var left, right string
		left, err = checkGeneration(ctx, p.Kind, p.Before.Link)
		if err == nil {
			right, err = checkGeneration(ctx, p.Kind, p.After.Link)
		}
		guard = left + right
	}
	if guard != p.Dependency || err != nil {
		return errCoordBusy
	}
	return nil
}

func (p servicePart) move(ctx context.Context, undo bool) error {
	from, to := p.pair(undo)
	current, err := p.read(ctx, undo)
	if err != nil {
		return err
	}
	if current.equal(to) {
		return nil
	}
	if !current.equal(from) {
		return errCoordBusy
	}
	switch p.Kind {
	case "devices", "panel":
		err = p.writeDatabase(ctx, undo)
	case "startup":
		err = privilegedagent.SetMonitorBoot(ctx, string(to.Data))
	default:
		path := servicePath(p.Kind)
		if path == "" {
			return os.ErrInvalid
		}
		if to.Link != "" {
			hash, e := fingerprintGeneration(ctx, p.Kind, to.Link, false)
			if e != nil || len(p.Dependency) != 128 || undo && hash != p.Dependency[:64] || !undo && hash != p.Dependency[64:] {
				return errCoordRecovery
			}
		}
		file := privilegedagent.RestoreFile{Exists: to.Exists, Data: to.Data, Link: to.Link, Mode: 0600}
		err = privilegedagent.WriteOwnedFile(path, file, to.UID, to.GID)
	}
	if err != nil {
		return err
	}
	actual, err := p.read(ctx, undo)
	if err != nil || !actual.equal(to) {
		return errCoordRecovery
	}
	return nil
}
