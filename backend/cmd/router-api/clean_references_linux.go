package main

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// Only the disabled DDNS owner's validated reference can supply a new
// profile. No general file import can create accounts or start a provider.
func (in *cleanRestore) checkDependencies(base portable.Document, names roles.Resolver, policy map[string]string, missing []string) []string {
	if policy["disabled-ddns"] != "reenter" || policy["ddns"] != "" || base.Sections.Services == nil {
		return missing
	}
	f := in.source.archive.resources
	original, err := roles.ParseSnapshot(f["reference/roles.json"])
	var ref struct {
		Revision string
		Profiles []ddns.Profile
	}
	if err != nil || !canonicalRecord(f["reference/ddns.json"], &ref) {
		return missing
	}
	for i, p := range ref.Profiles {
		switch p.Device {
		case original.WAN:
			p.Device = names.WAN
		case original.LAN:
			p.Device = names.LAN
		case original.Management:
			p.Device = names.Management
		default:
			return missing
		}
		if p.Interface != "" {
			p.Interface = p.Device
		}
		ref.Profiles[i] = p
	}
	if _, err := ddns.RestoreDisabled(ref.Profiles, ref.Revision); err != nil {
		return missing
	}
	in.profiles = ref.Profiles
	in.addDDNS = len(base.Sections.Services.DDNS) == 0
	policy["disabled-ddns"] = "disabled-reenter-before-activation"
	return slices.DeleteFunc(missing, func(s string) bool { return s == "reenter.disabled-ddns" })
}

// Only supply the references that the disabled owner just validated.
// The actual generation, comparison and undo image still use the real base.
func (in *cleanRestore) validationTarget(base, doc portable.Document) portable.Document {
	if in != nil && in.addDDNS && doc.Sections.Services != nil {
		s := *base.Sections.Services
		s.DDNS = doc.Sections.Services.DDNS
		base.Sections.Services = &s
	}
	return base
}

func (in *cleanRestore) services(old, doc portable.Sections) (serviceInput, error) {
	if in == nil || !in.addDDNS {
		return fileServices(old, doc)
	}
	if old.Services == nil || doc.Services == nil || len(old.Services.DDNS) != 0 || len(doc.Services.DDNS) != len(in.profiles) {
		return serviceInput{}, errServicePlan
	}
	s := *doc.Services
	s.DDNS = old.Services.DDNS
	s.Dependencies = slices.DeleteFunc(slices.Clone(s.Dependencies), func(d portable.Dependency) bool { return d.ID == "disabled-ddns" && d.Policy == "reenter" })
	doc.Services = &s
	input, err := fileServices(old, doc)
	input.disabledDNS = &in.profiles
	return input, err
}

// Compare unaliased owner references as well as the editable projection.
// Release, local login, TLS and SSH identity are target-owned. Generations
// are compared for admission, never copied from a foreign installation.
func cleanReferences(files configurationFiles, profiles []ddns.Profile) (map[string]string, error) {
	result := map[string]string{}
	for name, data := range files {
		switch fileClass(name) {
		case "roles", "wan.line", "wan.ip", "lan", "lan.dns", "lan.reservations", "firewall", "routing", "sqm", "services", "backup", "maintenance", "tls":
			// Validated by the full network/service re-export and package checks.
			continue
		case "ddns":
			if name == "reference/ddns.json" {
				if profiles == nil {
					var ref struct {
						Revision string
						Profiles []ddns.Profile
					}
					if !canonicalRecord(data, &ref) {
						return nil, errInvalidArchive
					}
					profiles = ref.Profiles
				}
				result[name] = digestJSON(profiles)
				continue
			}
		case "monitor":
			if name == "reference/monitor.json" {
				var fields map[string]json.RawMessage
				if json.Unmarshal(data, &fields) != nil {
					return nil, errInvalidArchive
				}
				delete(fields, "interval_seconds")
				delete(fields, "timeout_seconds")
				result[name] = digestJSON(fields)
				continue
			}
		}
		result[name] = fingerprint(data)
	}
	return result, nil
}

func currentReferences(ctx context.Context, source *cleanSource) (map[string]string, error) {
	inputs, err := agent.ReadLockedConfiguration(ctx)
	if err != nil {
		return nil, err
	}
	inputs, err = withAPIReferences(inputs)
	if err != nil {
		return nil, err
	}
	public, err := publicFiles(inputs)
	if err != nil {
		return nil, err
	}
	files := configurationFiles{}
	for _, v := range public {
		files[v.Name] = v.Data
	}
	if source != nil && len(source.private) > 0 {
		_, material, e := collectMaterial(inputs)
		if e != nil {
			return nil, e
		}
		owners, e := material.recover(files)
		if e != nil || !reflect.DeepEqual(owners, source.owners) {
			return nil, errInvalidArchive
		}
	}
	return cleanReferences(files, nil)
}

func (in *cleanRestore) checkReferences(ctx context.Context, r *readiness) bool {
	source, err := cleanReferences(in.source.archive.resources, in.profiles)
	current, e := currentReferences(ctx, &in.source)
	if e != nil || err != nil {
		r.block("protected_owner_unverified")
		return false
	}
	if in.addDDNS {
		if _, exists := current["reference/ddns.json"]; exists {
			r.block("ddns_target_changed")
			return false
		}
		current["reference/ddns.json"] = digestJSON(in.profiles)
	}
	for _, group := range []map[string]string{source, current} {
		for name := range group {
			if current[name] != source[name] {
				owner := fileClass(name)
				if owner == "" || strings.ContainsAny(owner, "/\\") {
					owner = "other"
				}
				r.block("owner_reference." + owner)
			}
		}
	}
	in.refs = digestJSON(source)
	return r.Status == "full"
}

type cleanReadback struct{ Before, After, Source string }

func (v cleanReadback) verify(ctx context.Context, m *network.StaticWANManager, after bool) error {
	expected := v.Before
	if after {
		expected = v.After
	}
	b, _, err := lockedFileBase(ctx, m)
	if err != nil || !validRevision(expected) || digestJSON(b.document.Canonical()) != expected {
		return errCoordBusy
	}
	if after {
		refs, e := currentReferences(ctx, nil)
		if e != nil || !validRevision(v.Source) || digestJSON(refs) != v.Source {
			return errCoordBusy
		}
	}
	return nil
}
