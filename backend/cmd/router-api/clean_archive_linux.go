package main

import (
	"bytes"
	"context"
	"encoding/json"
	"filippo.io/age"
	"slices"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// Only the readiness report may be serialized. Neither the database image,
// the material nor the projected settings belong in logs or in that report.
type cleanSource struct {
	archive restoreArchive
	private []string
	owners  recoveredOwners
}

func (v *transferStore) cleanInput(ctx context.Context, data []byte, key, approved string) (cleanSource, string) {
	var result cleanSource
	if !validDigest(approved) || fingerprint(data) != approved {
		return result, "source_digest"
	}
	raw, err := openArchive(data, key)
	if err != nil {
		return result, "recipient_or_integrity"
	}
	defer clear(raw)
	if bytes.HasPrefix(raw, []byte("PK\x03\x04")) {
		result.archive, err = parseRestoreArchive(ctx, raw, "")
		if err != nil {
			return cleanSource{}, "snapshot_or_schema"
		}
		return result, ""
	}
	// A separate envelope must also pass the local selection and revocation
	// rules. Checking it never saves the object or selects a generation.
	id, err := age.ParseX25519Identity(key)
	if err != nil {
		return result, "recipient_or_integrity"
	}
	result.owners, err = v.admit(ctx, "check", data, id, approved)
	if err != nil {
		return cleanSource{}, "protected_material"
	}
	var env transferEnvelope
	if !canonicalRecord(raw, &env) {
		return cleanSource{}, "protected_material"
	}
	defer clear(env.Snapshot)
	result.archive, err = parseRestoreArchive(ctx, env.Snapshot, "")
	if err != nil {
		return cleanSource{}, "snapshot_or_schema"
	}
	result.private = env.Material.classes()
	return result, ""
}

// Projection uses the same service and network adapters as a live export.
// Only the source LAN zone changes, never an arbitrary zone in the image.
func (s cleanSource) project(target roles.Resolver) (portable.Document, map[string]string, error) {
	a := s.archive
	var empty portable.Document
	if a.format.Version != 5 {
		return empty, nil, errUnsupportedFormat
	}
	c, err := network.ArchivedNetwork(a.resources)
	if err != nil {
		return empty, nil, err
	}
	doc, ports, err := portable.Applied(c)
	if err != nil {
		return empty, nil, err
	}
	panel := panelSource{policy: authsession.Policy{Idle: 720, Absolute: 720}, profiles: []devices.ArchivedProfile{}}
	if raw, ok := a.settings["admin.session_policy"]; ok && (json.Unmarshal([]byte(raw), &panel.policy) != nil || !panel.policy.Valid()) {
		return empty, nil, errInvalidArchive
	}
	for _, p := range a.profiles {
		if p.Zone != c.Roles.LAN {
			return empty, nil, errInvalidArchive
		}
		if p.Name == "" && p.Comment == "" && p.OfflineAfterMinutes == 15 {
			continue
		}
		p.Zone = target.LAN
		panel.profiles = append(panel.profiles, p)
	}
	doc, err = completeConfiguration(doc, a.resources, c.Roles, panel)
	if err != nil {
		return empty, nil, err
	}
	return doc.Canonical(), ports, nil
}

// These classes are derived from freshly checked owner records, not from
// user assertions about which secrets might be available.
func (s cleanSource) dependencies() (map[string]string, []string) {
	policy := referencePolicy(s.archive.resources)
	var pending []string
	for k, mode := range policy {
		switch mode {
		case "separate":
			if slices.Contains(s.private, k) {
				policy[k] = "checked-in-memory"
			} else {
				pending = append(pending, "secret."+k)
			}
		case "reenter":
			if k != "wifi" || s.archive.resources["reference/wifi.json"] != nil {
				pending = append(pending, "reenter."+k)
			}
		case "confirm-recipient":
			var schedule archiveSchedule
			if json.Unmarshal(s.archive.resources["reference/schedule.json"], &schedule) != nil || schedule.Recipient != "" || schedule.Enabled {
				pending = append(pending, "schedule.recipient")
			}
		}
	}
	return policy, pending
}
