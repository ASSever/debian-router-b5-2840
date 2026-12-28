package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// Never expose this structure on the wire. The local agent reply may
// contain credentials, including values excluded even from ordinary backups.
type configurationSources struct {
	network network.ConfirmedNetwork
	files   []agent.BackupConfig
}
type readSources func(context.Context) (configurationSources, error)

func readConfigurationSources(ctx context.Context) (configurationSources, error) {
	response, err := agent.SendRequest(ctx, agentSocketPath(), "configuration-sources")
	if err == nil && (response.Error == "network_pending" || response.Error == "network_busy") {
		return configurationSources{}, errSnapshotBusy
	}
	if err != nil || response.Status != "ok" || response.Error != "" || response.ConfirmedNetwork == nil || response.BackupConfigs == nil {
		return configurationSources{}, errInvalidArchive
	}
	return joinConfigurationSources(*response.ConfirmedNetwork, *response.BackupConfigs, response.FileEpoch)
}
func joinConfigurationSources(confirmed network.ConfirmedNetwork, configs []agent.BackupConfig, epoch string) (configurationSources, error) {
	files, err := withAPIReferences(configs)
	if err != nil {
		return configurationSources{}, err
	}
	slices.SortFunc(files, func(a, b agent.BackupConfig) int { return strings.Compare(a.Name, b.Name) })
	if epoch != "" {
		confirmed.Generation = fmt.Sprintf("%x", sha256.Sum256([]byte(confirmed.Generation+epoch)))
	}
	confirmed.Observed = network.NetworkObservation{}
	return configurationSources{confirmed, files}, nil
}

type profileVersion struct {
	Zone     string
	MAC      string
	Revision int64
}

type panelSource struct {
	profiles     []devices.ArchivedProfile
	revisions    []profileVersion
	policy       authsession.Policy
	policyRecord string
}

// Keep each transaction local. In particular, do not hold the API's
// SQLite connection across a call to the privileged agent.
func readPanelSource(ctx context.Context, db *sql.DB) (panelSource, error) {
	var s panelSource
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return s, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key='admin.session_policy'").Scan(&s.policyRecord)
	if errors.Is(err, sql.ErrNoRows) {
		s.policy = authsession.Policy{Idle: 720, Absolute: 720}
	} else if err != nil || json.Unmarshal([]byte(s.policyRecord), &s.policy) != nil || !s.policy.Valid() {
		return s, errInvalidArchive
	}
	rows, err := tx.QueryContext(ctx, `SELECT zone,mac,name,comment,offline_after_minutes,revision FROM device_profiles
 WHERE revision<>0 OR name<>'' OR comment<>'' OR offline_after_minutes<>15 ORDER BY zone,mac LIMIT 2049`)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	s.profiles = []devices.ArchivedProfile{}
	for rows.Next() {
		var p devices.ArchivedProfile
		var revision int64
		if err := rows.Scan(&p.Zone, &p.MAC, &p.Name, &p.Comment, &p.OfflineAfterMinutes, &revision); err != nil {
			return s, err
		}
		if p.Name != "" || p.Comment != "" || p.OfflineAfterMinutes != 15 {
			s.profiles = append(s.profiles, p)
		}
		s.revisions = append(s.revisions, profileVersion{p.Zone, p.MAC, revision})
	}
	return s, rows.Err()
}

func editableConfiguration(src configurationSources, panel panelSource) (portable.Document, error) {
	var empty portable.Document
	names, err := roles.Runtime()
	if err != nil || names != src.network.Roles || len(src.network.Generation) != 64 || src.network.Revision == "" {
		return empty, errInvalidArchive
	}
	doc, _, err := portable.Applied(src.network)
	if err != nil {
		return empty, err
	}
	public, err := publicFiles(src.files)
	if err != nil {
		return empty, err
	}
	profiles, err := json.Marshal(panel.profiles)
	if err != nil {
		return empty, err
	}
	settings := map[string]string{"snapshot.devices": string(profiles)}
	if panel.policyRecord != "" {
		settings["admin.session_policy"] = panel.policyRecord
	}
	manifest := snapshotFormat{Version: 5}
	if err := manifest.inventory(settings, 0, public); err != nil {
		return empty, err
	}
	files := map[string][]byte{}
	for _, f := range public {
		files[f.Name] = f.Data
	}
	if snapshot, err := roles.ParseSnapshot(files["reference/roles.json"]); err != nil || snapshot != names {
		return empty, errInvalidArchive
	}
	if (files[pppReference] != nil) != (src.network.PPP != nil) {
		return empty, errInvalidArchive
	}
	return completeConfiguration(doc, files, names, panel)
}

func completeConfiguration(doc portable.Document, files configurationFiles, names roles.Resolver, panel panelSource) (portable.Document, error) {
	var empty portable.Document
	services, err := projectServices(files, names, panel.policy)
	if err != nil {
		return empty, err
	}
	doc.Sections.Services = services
	if files[subscriptionReference] != nil {
		doc.Sections.Proxy = &portable.Proxy{Subscription: "proxy-subscription"}
	}
	items := make([]portable.Device, 0, len(panel.profiles))
	for _, p := range panel.profiles {
		key := sha256.Sum256([]byte(p.Zone + "\x00" + p.MAC))
		items = append(items, portable.Device{ID: fmt.Sprintf("device-%x", key[:16]), Zone: p.Zone, MAC: p.MAC, Name: p.Name, Comment: p.Comment, Offline: p.OfflineAfterMinutes})
	}
	doc.Sections.Devices = &portable.Collection[portable.Device]{Mode: "merge", Items: items}
	return doc, doc.Validate()
}

var exportSlot = make(chan struct{}, 1)

type configurationBase struct {
	document   portable.Document
	generation [32]byte
}

func collectConfiguration(ctx context.Context, db *sql.DB, read readSources) (configurationBase, error) {
	var empty configurationBase
	release, err := stateBarrier(false)
	if err != nil {
		return empty, err
	}
	defer release()
	return collectLockedConfiguration(ctx, db, read)
}

func collectLockedConfiguration(ctx context.Context, db *sql.DB, read readSources) (configurationBase, error) {
	var empty configurationBase
	if _, err := os.Lstat(filepath.Join(proxyStateDirectory(), restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
		return empty, errSnapshotBusy
	}
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	first, err := readPanelSource(ctx, db)
	if err != nil {
		return empty, err
	}
	before, err := read(ctx)
	if err != nil {
		return empty, err
	}
	after, err := read(ctx)
	if err != nil {
		return empty, err
	}
	last, err := readPanelSource(ctx, db)
	if err != nil {
		return empty, err
	}
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(first, last) {
		return empty, errSnapshotBusy
	}
	doc, err := editableConfiguration(before, first)
	if err != nil {
		return empty, err
	}
	// A content generation covers even changes that project to the same
	// editable document. Never publish this digest or log its private inputs.
	hash := sha256.New()
	enc := json.NewEncoder(hash)
	for _, v := range []any{before.network, first.policyRecord, first.profiles, first.revisions} {
		if err := enc.Encode(v); err != nil {
			return empty, err
		}
	}
	for _, file := range before.files {
		if err := enc.Encode(file.Name); err != nil {
			return empty, err
		}
		digest := sha256.Sum256(file.Data)
		hash.Write(digest[:])
	}
	return configurationBase{doc, [32]byte(hash.Sum(nil))}, nil
}

var errConfigurationSize = errors.New("configuration cannot be serialized")

// A single bounded preparation, including parsing and both encoders.
// Release the slot before attempting to write to a slow client.
func prepareConfiguration(ctx context.Context, db *sql.DB, read readSources, format string) ([]byte, error) {
	select {
	case exportSlot <- struct{}{}:
		defer func() { <-exportSlot }()
	default:
		return nil, errSnapshotBusy
	}

	base, err := collectConfiguration(ctx, db, read)
	if err != nil {
		return nil, err
	}
	doc := base.document
	data, err := portable.Encode(doc)
	if err == nil && (format == "format=yaml" || format == "format=pair") {
		var y []byte
		y, err = portable.EncodeYAML(doc)
		if format == "format=pair" && err == nil {
			// Strings prevent a client-side number conversion before validation.
			data, err = json.Marshal(struct {
				JSON string `json:"json"`
				YAML string `json:"yaml"`
			}{string(data), string(y)})
		} else {
			data = y
		}
	}

	if err != nil {
		return nil, errConfigurationSize
	}
	return data, nil
}

func (a *api) exportConfiguration(w http.ResponseWriter, r *http.Request) {
	a.serveConfiguration(w, r, readConfigurationSources)
}

func (a *api) serveConfiguration(w http.ResponseWriter, r *http.Request, read readSources) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	r.Header.Set("X-Router-Passive", "1")
	if !a.authorizeAdministrator(w, r) {
		return
	}
	site := r.Header.Get("Sec-Fetch-Site")
	if r.Header.Get("X-Router-Export") != "1" || site != "" && site != "same-origin" || r.Header.Get("Origin") != "" && !sameOrigin(r) {
		writeJSON(w, 403, map[string]string{"error": "configuration_forbidden"})
		return
	}
	format := r.URL.RawQuery
	if r.Method != "GET" || format != "" && format != "format=json" && format != "format=yaml" && format != "format=pair" {
		writeJSON(w, 400, map[string]string{"error": "invalid_export_request"})
		return
	}
	data, err := prepareConfiguration(r.Context(), a.db, read, format)
	if errors.Is(err, errSnapshotBusy) {
		writeJSON(w, 409, map[string]string{"error": "configuration_changed"})
		return
	}
	if errors.Is(err, errConfigurationSize) {
		writeJSON(w, 422, map[string]string{"error": "configuration_unrepresentable"})
		return
	}
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "configuration_unavailable"})
		return
	}
	// A slow owner read must not outlive logout or revocation.
	if !a.authorizeAdministrator(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="router-configuration.json"`)
	switch format {
	case "format=yaml":
		w.Header().Set("Content-Type", "application/yaml")
		w.Header().Set("Content-Disposition", `attachment; filename="router-configuration.yaml"`)
	case "format=pair":
		w.Header().Set("Content-Disposition", `attachment; filename="router-configuration-pair.json"`)
	}
	_, _ = w.Write(data)
}
