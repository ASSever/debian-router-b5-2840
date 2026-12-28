package main

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/sqm"
)

var errServicePlan = errors.New("unsupported service change, missing local dependency or invalid owner")

type serviceInterval struct {
	ID       string `json:"id"`
	Interval int    `json:"interval_seconds"`
}
type serviceRetention struct {
	Hours int `json:"hours"`
	Keep  int `json:"keep"`
	MiB   int `json:"mib"`
}
type serviceStartup struct {
	ID   string `json:"id"`
	Mode string `json:"mode"`
}

// This is an offline patch, never a set of commands or a path list.
// Activations, schedules with a recipient, endpoints and secrets have
// no representation on this input boundary.
type serviceInput struct {
	// Only the typed file planner can supply more than one device.
	profiles    *[]devices.ArchivedProfile
	disabledDNS *[]ddns.Profile
	Device      *devices.ArchivedProfile `json:"device,omitempty"`
	Policy      *authsession.Policy      `json:"panel,omitempty"`
	Monitor     *monitor.Config          `json:"monitor,omitempty"`
	DDNS        *serviceInterval         `json:"ddns,omitempty"`
	MQTT        *int                     `json:"mqtt_interval_seconds,omitempty"`
	Proxy       string                   `json:"proxy_generation,omitempty"`
	VPN         string                   `json:"vpn_generation,omitempty"`
	Client      string                   `json:"vpn_client_generation,omitempty"`
	Zapret      string                   `json:"zapret_generation,omitempty"`
	SQM         *sqm.Profile             `json:"sqm_preset,omitempty"`
	Schedule    *serviceRetention        `json:"schedule,omitempty"`
	Startup     *serviceStartup          `json:"startup,omitempty"`
}

func validServiceJSON(raw []byte) bool { return jsontext.Value(raw).IsValid() }

// Reject aliases, unknown keys, duplicate keys and nulls that would turn
// into an omitted action. Reordering object members remains permissible.
func strictServiceJSON(raw []byte, v any) error {
	if !validServiceJSON(raw) || json.Unmarshal(raw, v) != nil {
		return os.ErrInvalid
	}
	canonical, err := json.Marshal(v)
	var original, decoded any
	if err != nil || json.Unmarshal(raw, &original) != nil || json.Unmarshal(canonical, &decoded) != nil || !reflect.DeepEqual(original, decoded) {
		return os.ErrInvalid
	}
	return nil
}

type serviceImage struct {
	Sequence string
	Parts    []servicePart
	Units    map[string]string
}

func serviceUnitState(ctx context.Context, parts []servicePart) (map[string]string, error) {
	entries := map[string]privilegedagent.RegistryEntry{}
	for _, u := range privilegedagent.ConfigurationRegistry(ctx) {
		entries[u.ID] = u
	}
	units := map[string]string{}
	for _, id := range []string{"agent", "api"} {
		e := entries[id]
		if !e.Active || !e.Installed || e.Failed {
			return nil, errServicePlan
		}
		units[id] = e.Revision
	}
	for _, part := range parts {
		switch part.Kind {
		case "monitor", "ddns", "mqtt", "proxy", "zapret":
			u := entries[part.Kind]
			if !u.Installed || u.State != "inactive" || u.Enabled != "disabled" {
				return nil, errServicePlan
			}
			for _, dep := range u.Dependencies {
				if !entries[dep].Active {
					return nil, errServicePlan
				}
				units[dep] = entries[dep].Revision
			}
			units[part.Kind] = u.Revision
		case "startup":
			u := entries["monitor"]
			if !u.Installed || len(u.Actions) == 0 || u.Failed {
				return nil, errServicePlan
			}
			// Autostart itself is in the image. Keep the process identity and
			// restart information as an independent guard across this change.
			v, e := trialCommand("systemctl", "show", "-p", "InvocationID,ActiveState,NRestarts,MainPID", "debian-router-monitor.service")
			if e != nil || v == "" {
				return nil, errServicePlan
			}
			units["startup"] = digestJSON(v)
		case "vpn", "vpn-client", "sqm":
			if !entries["network"].Active {
				return nil, errServicePlan
			}
			units["network"] = entries["network"].Revision
		}
	}
	return units, nil
}
func planServices(ctx context.Context, in serviceInput, prefix string) (serviceImage, error) {
	s := serviceImage{Sequence: prefix}
	if in.Startup != nil {
		// Validate existence even for protected units. Imported files cannot
		// turn a disabled external service on, including at the next boot.
		found := false
		for _, u := range privilegedagent.ConfigurationRegistry(ctx) {
			if u.ID == in.Startup.ID && u.Installed {
				found = true
			}
		}
		if !found || in.Startup.ID != "monitor" || in.Startup.Mode != "disabled" || in.Monitor != nil {
			return s, errServicePlan
		}
	}
	if err := s.planDatabase(ctx, in); err != nil {
		return s, errServicePlan
	}
	for _, a := range []struct {
		id  string
		set bool
	}{{"monitor", in.Monitor != nil}, {"ddns", in.DDNS != nil || in.disabledDNS != nil}, {"mqtt", in.MQTT != nil}} {
		if a.set && s.planFile(a.id, in) != nil {
			return s, errServicePlan
		}
	}
	for _, l := range []struct{ kind, name string }{{"proxy", in.Proxy}, {"vpn", in.VPN}, {"vpn-client", in.Client}, {"zapret", in.Zapret}} {
		if l.name != "" && s.planLink(ctx, l.kind, l.name) != nil {
			return s, errServicePlan
		}
	}
	if in.SQM != nil && s.planFile("sqm", in) != nil {
		return s, errServicePlan
	}
	if in.Startup != nil {
		p := servicePart{Kind: "startup"}
		var err error
		p.Before, err = p.read(ctx, false)
		if err != nil || string(p.Before.Data) != "enabled" {
			return s, errServicePlan
		}
		p.After = serviceValue{Data: []byte(in.Startup.Mode)}
		s.Parts = append(s.Parts, p)
	}
	if in.Schedule != nil && s.planFile("schedule", in) != nil {
		return s, errServicePlan
	}
	if len(s.Parts) == 0 {
		return s, errServicePlan
	}
	var err error
	s.Units, err = serviceUnitState(ctx, s.Parts)
	return s, err
}

func (s serviceImage) owners() []string {
	var names []string
	for _, p := range s.Parts {
		names = append(names, p.Kind)
	}
	return names
}

func (s serviceImage) verify(ctx context.Context, after bool) error {
	units, err := serviceUnitState(ctx, s.Parts)
	if err != nil || !reflect.DeepEqual(s.Units, units) {
		return errCoordBusy
	}
	for _, p := range s.Parts {
		want, _ := p.pair(after)
		current, e := p.read(ctx, false)
		if e != nil || !current.equal(want) || p.verifyDependencies(ctx, current) != nil {
			return errCoordBusy
		}
	}
	return nil
}

func (s serviceImage) move(ctx context.Context, undo bool, step func(string) error) error {
	parts := slices.Clone(s.Parts)
	if undo {
		slices.Reverse(parts)
	}
	var failed error
	for _, p := range parts {
		if err := p.move(ctx, undo); err != nil || step(p.Kind) != nil {
			if !undo {
				return errCoordRecovery
			}
			// Leave the admission fence up, but still try every earlier owner.
			failed = errCoordRecovery
		}
	}
	return failed
}
func (s serviceImage) revision() string { return digestJSON(s) }
func (s serviceImage) valid(prefix string) bool {
	if prefix != s.Sequence || len(s.Parts) == 0 {
		return false
	}
	allowed := strings.Fields("devices panel monitor ddns mqtt proxy vpn vpn-client zapret sqm startup schedule")
	prev := -1
	for _, p := range s.Parts {
		i := slices.Index(allowed, p.Kind)
		if i <= prev || p.Before.equal(p.After) {
			return false
		}
		prev = i
	}
	return true
}
