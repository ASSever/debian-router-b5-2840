package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/configplan"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

// Only allow differences representable by an offline service adapter.
// Compare everything left after translating, including local references.
func fileServices(old, doc portable.Sections) (serviceInput, error) {
	var in serviceInput
	if doc.Proxy != nil && !reflect.DeepEqual(old.Proxy, doc.Proxy) {
		return in, errServicePlan
	}
	if edit := doc.Devices; edit != nil {
		if edit.Mode != "merge" || edit.Delete != nil || old.Devices == nil {
			return in, errServicePlan
		}
		byID := map[string]portable.Device{}
		for _, d := range old.Devices.Items {
			byID[d.ID] = d
		}
		var profiles []devices.ArchivedProfile
		for _, d := range edit.Items {
			if byID[d.ID] == d {
				continue
			}
			key := sha256.Sum256([]byte(d.Zone + "\x00" + d.MAC))
			if d.ID != fmt.Sprintf("device-%x", key[:16]) || d.Name == "" && d.Comment == "" && d.Offline == 15 {
				return in, errServicePlan
			}
			profiles = append(profiles, devices.ArchivedProfile{Key: devices.Key{Zone: d.Zone, MAC: d.MAC}, Settings: devices.Settings{Name: d.Name, Comment: d.Comment, OfflineAfterMinutes: d.Offline}})
		}
		if len(profiles) == 1 {
			in.Device = &profiles[0]
		} else if len(profiles) > 1 {
			in.profiles = &profiles
		}
	}
	if doc.Services == nil {
		return in, nil
	}
	if old.Services == nil {
		return in, errServicePlan
	}
	before, next := *old.Services, *doc.Services
	if before.Panel != next.Panel {
		in.Policy = &authsession.Policy{Idle: int64(next.Panel.Idle), Absolute: int64(next.Panel.Absolute)}
		next.Panel.Idle, next.Panel.Absolute = before.Panel.Idle, before.Panel.Absolute
	}
	if p := next.Schedule; p != before.Schedule {
		if p.Enabled || p.Recipient != "" || before.Schedule.Enabled || before.Schedule.Recipient != "" {
			return in, errServicePlan
		}
		in.Schedule = &serviceRetention{Hours: p.Hours, Keep: p.Keep, MiB: p.MiB}
		next.Schedule = before.Schedule
	}
	if next.SQMPreset != nil && !reflect.DeepEqual(next.SQMPreset, before.SQMPreset) {
		in.SQM = next.SQMPreset
		next.SQMPreset = before.SQMPreset
	}
	if len(next.Units) == len(before.Units) {
		next.Units = slices.Clone(next.Units)
		for i, u := range next.Units {
			if u == before.Units[i] {
				continue
			}
			if u.ID != "monitor" || before.Units[i].ID != u.ID || u.Mode != "disabled" {
				return in, errServicePlan
			}
			in.Startup = &serviceStartup{ID: u.ID, Mode: u.Mode}
			next.Units[i] = before.Units[i]
		}
	}
	if len(next.MQTT) == len(before.MQTT) {
		next.MQTT = slices.Clone(next.MQTT)
		for i, p := range next.MQTT {
			if p.ID == "panel" && !p.Enabled && p.Interval != before.MQTT[i].Interval {
				interval := p.Interval
				in.MQTT = &interval
				next.MQTT[i].Interval = before.MQTT[i].Interval
			}
		}
	}
	if len(next.Monitoring) == 1 && len(before.Monitoring) == 1 && next.Monitoring[0].ID == "panel" && before.Monitoring[0].ID == "panel" && !reflect.DeepEqual(next.Monitoring, before.Monitoring) {
		// Preserve private target names. They are aliases in an exported file.
		p := next.Monitoring[0]
		value, err := serviceFile("monitor")
		var cfg monitor.Config
		if err != nil || !value.Exists || strictServiceJSON(value.Data, &cfg) != nil {
			return in, errServicePlan
		}
		cfg.IntervalSeconds, cfg.TimeoutSeconds = p.Interval, p.Timeout
		in.Monitor = &cfg
		next.Monitoring = slices.Clone(next.Monitoring)
		next.Monitoring[0].Interval = before.Monitoring[0].Interval
		next.Monitoring[0].Timeout = before.Monitoring[0].Timeout
	}
	if !reflect.DeepEqual(next, before) {
		return in, errServicePlan
	}
	return in, nil
}

// Replay the same two independent source reads used by compare. The
// directory, installer, network and profile locks are already held here.
func lockedFileBase(ctx context.Context, m *network.StaticWANManager) (configurationBase, *network.ConfirmedNetwork, error) {
	var current *network.ConfirmedNetwork
	path := apiPrivateDir + "/router.db"
	if _, err := serviceAccess(path, true, true); err != nil {
		return configurationBase{}, nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(3000)&_pragma=trusted_schema(0)")
	if err != nil {
		return configurationBase{}, nil, err
	}
	defer db.Close()
	base, err := collectLockedConfiguration(ctx, db, func(ctx context.Context) (configurationSources, error) {
		n, e := agent.ReadFoundation(ctx, m)
		if e != nil {
			return configurationSources{}, e
		}
		current = n
		files, e := agent.ReadLockedConfiguration(ctx)
		if e != nil {
			return configurationSources{}, e
		}
		epoch, e := agent.FileEpoch()
		if e != nil {
			return configurationSources{}, e
		}
		return joinConfigurationSources(*n, files, epoch)
	})
	return base, current, err
}

func fileNetwork(old, candidate portable.Document) (portable.Document, error) {
	s := &candidate.Sections
	s.Services, s.Devices, s.Proxy = nil, nil, nil
	if s.WAN == nil {
		s.WAN = old.Sections.WAN
	}
	if s.LAN == nil {
		s.LAN = old.Sections.LAN
	}
	if s.Network == nil {
		s.Network = old.Sections.Network
	}
	if s.Rules == nil {
		s.Rules = old.Sections.Rules
	}
	// Omission cannot authorize removal of a bridge or unkeyed list.
	if old.Sections.Network.Bridge != nil && s.Network.Bridge == nil {
		return portable.Document{}, errServicePlan
	}
	return candidate.ResolveLinked(old, false)
}

func (c rehearsal) planFileOperation(ctx context.Context, m *network.StaticWANManager, log coordLog, q agent.FileCommand) (foundationImage, *fileDecision, error) {
	return c.planWithRestore(ctx, m, log, q, nil)
}

func (c rehearsal) planWithRestore(ctx context.Context, m *network.StaticWANManager, log coordLog, q agent.FileCommand, restore *cleanRestore) (foundationImage, *fileDecision, error) {
	var image foundationImage
	base, current, err := lockedFileBase(ctx, m)
	if err != nil {
		return image, nil, errCoordBusy
	}
	if time.Now().Unix() >= q.Expires || hex.EncodeToString(base.generation[:]) != q.Base {
		return image, nil, errFileStale
	}
	targetBase := base.document
	if restore != nil {
		targetBase = restore.validationTarget(targetBase, restore.doc)
	}
	candidate, v := portable.Inspect(q.Document, "json").ValidateAgainst(targetBase)
	if !v.Valid {
		return image, nil, errServicePlan
	}
	candidate = candidate.Canonical()
	origin := base.document.Canonical()
	changes, err := configplan.Compare(origin, candidate)
	if err != nil || len(changes.Rows) == 0 {
		return image, nil, errServicePlan
	}
	var classes []string
	for _, row := range changes.Rows {
		// Keep the receipt vocabulary readable by the preceding release.
		// The local plan separately lists the disabled DDNS service and its
		// credential policy. Neither is an authorization to run the unit.
		if restore != nil && restore.addDDNS && (row.Owner == "dependencies" || row.Owner == "ddns") {
			row.Owner = "units"
		}
		if !slices.Contains(classes, row.Owner) {
			classes = append(classes, row.Owner)
		}
	}
	slices.Sort(classes)
	in, err := restore.services(origin.Sections, candidate.Sections)
	if err != nil {
		return image, nil, errServicePlan
	}
	if in.profiles != nil && restore == nil {
		return image, nil, errServicePlan
	}
	if in != (serviceInput{}) {
		s, err := planServices(ctx, in, c.prefix(log.Next))
		if err != nil || !s.valid(c.prefix(log.Next)) || s.verify(ctx, false) != nil {
			return image, nil, errServicePlan
		}
		image.Services = &s
	}
	before, refs, err := portable.Applied(*current)
	if err != nil {
		return image, nil, errServicePlan
	}
	target, err := fileNetwork(before, candidate)
	if err != nil {
		return image, nil, errServicePlan
	}
	binding, err := network.FoundationPorts()
	if err != nil {
		return image, nil, errServicePlan
	}
	image.Before, image.After = digestJSON(before), digestJSON(target.Canonical())
	if image.Before != image.After {
		next, e := foundationTarget(*current, target, refs, false)
		if e != nil {
			return image, nil, errServicePlan
		}
		image.Plan, err = m.PrepareFoundation(ctx, *current, binding, next, true)
	} else {
		if image.Services == nil {
			return image, nil, errServicePlan
		}
		image.Plan, err = m.ObserveFoundation(ctx, *current, binding)
	}
	if err != nil {
		return image, nil, errServicePlan
	}
	if restore != nil {
		if !cleanCompatible(origin, candidate) || digestJSON(candidate) != digestJSON(restore.doc) || binding != restore.choice {
			return image, nil, errServicePlan
		}
		image.Clean = &cleanReadback{Before: digestJSON(origin), After: digestJSON(candidate), Source: restore.refs}
	}
	meta := &fileDecision{Key: q.Key, Connection: q.Connection, Expires: q.Expires, Network: image.Before != image.After, Classes: strings.Join(classes, ","), Previous: foundationGateway(image.Plan.LAN), Gateway: foundationGateway(image.Plan.NextLAN)}
	if raw, e := json.Marshal(image); e != nil || len(raw) > maxCoordImage || !meta.validPlan() || q.Action != "preview" && !meta.valid() {
		return image, nil, errServicePlan
	}
	return image, meta, nil
}

func (c rehearsal) verifyConfiguration(ctx context.Context, m *network.StaticWANManager, image foundationImage, after bool) error {
	if err := c.verifyFoundation(ctx, m, image, after); err != nil {
		return err
	}
	if image.Services != nil {
		if err := image.Services.verify(ctx, after); err != nil {
			return err
		}
	}
	if image.Clean != nil {
		return image.Clean.verify(ctx, m, after)
	}
	return nil
}

// Network first, services second. On failure try both compensations,
// including with the panel and agent down during timer or boot recovery.
func (c rehearsal) moveConfiguration(ctx context.Context, m *network.StaticWANManager, j *coordJournal, f foundationImage, undo bool) error {
	moveServices := func() error {
		if f.Services == nil {
			return nil
		}
		return f.Services.move(ctx, undo, c.checkpoint)
	}
	moveNetwork := func() error {
		if !j.publishNetwork() {
			return nil
		}
		return c.moveFoundation(ctx, m, j, f, undo)
	}
	if undo {
		serviceErr := moveServices()
		if err := moveNetwork(); err != nil {
			return err
		}
		return serviceErr
	}
	if err := moveNetwork(); err != nil {
		return err
	}
	if err := moveServices(); err != nil {
		return err
	}
	if j.File != nil {
		return c.verifyConfiguration(ctx, m, f, true)
	}
	return nil
}
