package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/configplan"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

type readiness struct {
	Approval     string `json:"approval,omitempty"`
	Operation    string `json:"operation,omitempty"`
	Stage        string `json:"stage,omitempty"`
	restore      *cleanRestore
	Status       string            `json:"readiness"`
	Obstacles    []string          `json:"obstacles"`
	Package      bool              `json:"package_checked"`
	Format       int               `json:"snapshot_version,omitempty"`
	Source       int               `json:"source_schema,omitempty"`
	Image        int               `json:"archive_schema,omitempty"`
	Destination  int               `json:"target_schema,omitempty"`
	Migration    string            `json:"migration,omitempty"`
	Ports        string            `json:"ports,omitempty"`
	Local        string            `json:"local_access,omitempty"`
	Coverage     map[string]string `json:"coverage,omitempty"`
	Dependencies map[string]string `json:"dependencies,omitempty"`
	Changes      map[string]int    `json:"changes,omitempty"`
	Candidate    bool              `json:"candidate_checked"`
}

func (r *readiness) block(reasons ...string) {
	r.Obstacles = append(r.Obstacles, reasons...)
	if len(reasons) > 0 && r.Status == "full" {
		r.Status = "partial"
	}
}
func (r *readiness) reject(reason string) {
	r.Status = "impossible"
	r.block(reason)
}

// No settings, raw diagnostic text, hardware identities, hashes of secrets,
// or names from the source appear in the report. Only prepare-restore can
// issue a short-lived binding, which alone cannot authorize a write.
func (r *readiness) emit() error {
	slices.Sort(r.Obstacles)
	r.Obstacles = slices.Compact(r.Obstacles)
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		return err
	}
	if r.Status == "impossible" || r.Status == "receipt" && r.Stage != "waiting" && r.Stage != "confirmed" {
		return errInvalidArchive
	}
	return nil
}

func inspectCleanTarget(ctx context.Context, db *sql.DB, store *transferStore, data []byte, key, digest, mode string) error {
	r := readiness{Status: "full", Obstacles: []string{}}
	var first, count int
	if db.QueryRowContext(ctx, "SELECT min(version),max(version),count(*) FROM schema_migrations").Scan(&first, &r.Destination, &count) != nil || first != 1 || r.Destination != 4 || count != 4 {
		r.reject("target_schema")
		return r.emit()
	}
	input, reason := store.cleanInput(ctx, data, key, digest)
	if reason != "" {
		r.reject(reason)
		return r.emit()
	}
	var choice *network.RoleBinding
	if mode != "plan" {
		raw, err := transferCredential("transfer.ports")
		choice = &network.RoleBinding{}
		if err != nil || !canonicalRecord([]byte(raw), choice) {
			r.reject("role_choice")
			return r.emit()
		}
	}
	if mode == "restore" || mode == "prepare-restore" {
		r.restore = &cleanRestore{store: store, source: input, digest: digest, choice: *choice, apply: mode == "restore"}
		if code := r.restore.admit(ctx, key, &r); code != "" {
			r.reject(code)
			return r.emit()
		}
		if r.Operation != "" {
			return r.emit()
		}
	}
	err := withConfigurationOwners(mode == "restore", true, func(_ *network.NetworkTransaction) error {
		if !verifiedRestorePackage() {
			r.reject("target_package")
			return nil
		}
		r.Package = true
		m, err := network.NewFoundationManager()
		if err != nil {
			return err
		}
		if m.FoundationAccess(ctx) != nil {
			r.reject("management_access")
			return nil
		}
		r.Local = "keep-admin-ssh-and-target-tls"
		ports, err := network.FoundationPorts()
		if err != nil {
			r.reject("target_hardware")
			return nil
		}
		base, names, err := cleanTargetBase(ctx, db, m)
		if err != nil {
			return err
		}
		if base.document.Sections.Network == nil {
			r.block("initial_lan_required")
		}
		r.plan(input, base.document.Canonical(), names, ports, choice)
		if r.restore == nil && r.Status == "full" && len(r.Changes) > 0 {
			if err := input.preview(ctx, m, names, base); err != nil {
				r.block("owner_preflight")
			}
		}
		again, err := network.FoundationPorts()
		if err != nil || again != ports {
			return errCoordBusy
		}
		var fs syscall.Statfs_t
		if syscall.Statfs("/var/lib", &fs) != nil || !targetSpace(fs, len(data)) {
			r.block("target_space")
		}
		if r.restore != nil && r.Status == "full" {
			return r.restore.execute(ctx, m, base, names, &r)
		}
		return nil
	})
	if err != nil {
		r.reject("target_busy_or_changed")
	}
	if mode == "restore" && r.Operation == "" && r.Status != "impossible" {
		r.reject("restore_not_ready")
	}
	return r.emit()
}

func targetSpace(fs syscall.Statfs_t, size int) bool {
	if fs.Bsize <= 0 || fs.Ffree < 128 {
		return false
	}
	return fs.Bavail >= (uint64(2*maxRestoreBytes+size)+uint64(fs.Bsize)-1)/uint64(fs.Bsize)
}

// Require the installed owners to accept the exact diff against the same
// generation. Preview never creates a receipt, timer, or scratch directory.
func (s cleanSource) preview(ctx context.Context, m *network.StaticWANManager, names roles.Resolver, base configurationBase) error {
	c := fileCoordinator()
	log, active, err := c.readLog([]string{"foundation"})
	if err != nil || active != nil {
		return errCoordBusy
	}
	doc, _, err := s.project(names)
	if err != nil {
		return err
	}
	raw, err := portable.Encode(doc)
	if err != nil {
		return err
	}
	q := agent.FileCommand{Action: "preview", Document: raw, Base: hex.EncodeToString(base.generation[:]), Expires: time.Now().Unix() + 30}
	_, _, err = c.planFileOperation(ctx, m, log, q)
	return err
}

func (r *readiness) plan(input cleanSource, base portable.Document, names roles.Resolver, ports network.RoleBinding, choice *network.RoleBinding) {
	a := input.archive
	r.Format, r.Source, r.Image = a.format.Version, a.format.SourceSchema, a.format.ArchiveSchema
	r.Migration = "project-settings-only"
	r.Coverage = map[string]string{}
	for _, row := range a.format.Coverage {
		state := "captured"
		if row.Absent != "" {
			state = row.Absent
		}
		r.Coverage[row.ID] = state
	}
	r.Ports = "choose-wan-and-lan"
	if choice == nil {
		r.block("role_confirmation")
	} else if *choice != ports || ports.WAN != names.WAN || ports.LAN != names.LAN || ports.WANDeviceID == "" || ports.LANDeviceID == "" || ports.WANDeviceID == ports.LANDeviceID {
		r.reject("role_mismatch")
	} else {
		r.Ports = "confirmed-target-pair"
	}
	if r.Format < 5 {
		r.Migration = "legacy-inspection-only"
		r.block("legacy_incomplete", "fresh_protected_snapshot")
		return
	}
	if r.Format != 5 || r.Source != 4 || r.Image != 2 || len(r.Coverage) != len(snapshotAdapters) {
		r.reject("source_schema")
		return
	}
	policy, missing := input.dependencies()
	r.Dependencies = policy
	if r.restore != nil {
		missing = r.restore.checkDependencies(base, names, policy, missing)
	}
	r.block(missing...)
	for k := range a.settings {
		switch k {
		case "snapshot.devices", "admin.session_policy":
		case "desired.config":
			r.block("separate_draft")
		default:
			r.block("unknown_setting")
		}
	}
	doc, refs, err := input.project(names)
	if err != nil {
		r.reject("source_profiles_or_zone")
		return
	}
	for ref := range refs {
		if ref != "wan" && ref != "lan" && ref != "management" {
			r.block("unmapped." + ref)
		}
	}
	if r.restore != nil && base.Sections.Network != nil && !cleanCompatible(base, doc) {
		r.block("unmatched_target_settings")
	}
	r.compare(base, doc)
}

func (r *readiness) compare(base, doc portable.Document) {
	available := map[string]string{}
	for _, u := range base.Sections.Services.Units {
		available[u.ID] = u.Mode
	}
	for _, u := range doc.Sections.Services.Units {
		if u.Mode != "missing" && (available[u.ID] == "" || available[u.ID] == "missing") {
			r.block("component." + u.ID)
		}
	}
	raw, err := portable.Encode(doc)
	if err != nil {
		r.reject("invalid_candidate")
		return
	}
	candidate, validation := portable.Inspect(raw, "json").ValidateAgainst(r.restore.validationTarget(base, doc))
	if !validation.Valid {
		for _, issue := range validation.Issues {
			r.block(issue.Code + "." + strings.TrimPrefix(issue.Path, "sections."))
		}
		if validation.Truncated {
			r.block("diagnostics_truncated")
		}
		if len(validation.Issues) == 0 {
			r.reject("invalid_candidate")
		}
		return
	}
	changes, err := configplan.Compare(base, candidate)
	if err != nil {
		r.reject("comparison_failed")
		return
	}
	r.Candidate = true
	r.Changes = map[string]int{}
	for _, row := range changes.Rows {
		r.Changes[row.Owner]++
	}
	if _, err := r.restore.services(base.Sections, candidate.Sections); err != nil {
		for owner := range r.Changes {
			switch owner {
			case "lan", "wan", "firewall", "routing", "dns", "reservations":
				continue
			}
			r.block("review." + owner)
		}
		r.block("service_adapter")
	}
	if _, err := fileNetwork(base, candidate); base.Sections.Network != nil && err != nil {
		r.block("network_adapter")
	}
}
