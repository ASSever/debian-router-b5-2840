package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/coordgate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// Only constructed from an authenticated archive and root's credentials.
// None of these inputs are part of the HTTP or agent command schema.
type cleanRestore struct {
	store    *transferStore
	source   cleanSource
	digest   string
	choice   network.RoleBinding
	apply    bool
	token    string
	key      string
	doc      portable.Document
	refs     string
	addDDNS  bool
	profiles []ddns.Profile
}

func (in *cleanRestore) admit(ctx context.Context, key string, r *readiness) string {
	if len(in.source.private) > 0 {
		id, err := age.ParseX25519Identity(key)
		if err != nil || in.store.decision.Current != in.digest {
			return "protected_selection_required"
		}
		if _, err = in.store.admit(ctx, "verify", nil, id, in.digest); err != nil {
			return "protected_selection_changed"
		}
	}
	if !in.apply {
		return ""
	}
	token, err := transferCredential("transfer.approval")
	if err != nil || token == "" {
		return "approval_required"
	}
	in.token = token
	in.key = digestJSON([]any{"clean-restore", in.digest, in.choice, token})
	c := fileCoordinator()
	log, j, err := c.readLog([]string{"foundation"})
	if err != nil {
		return "coordinator_busy"
	}
	found, err := c.fileLookup(agent.FileCommand{Key: in.key}, log, j)
	if err == nil {
		// A replay reports a receipt only. It never certifies current state.
		r.Status, r.Operation, r.Stage = "receipt", found.ID, found.Stage
		return ""
	}
	if !errors.Is(err, errFileMissing) || coordgate.Blocked() {
		return "coordinator_busy"
	}
	return ""
}

func (in *cleanRestore) approval(base configurationBase, expires int64) string {
	return strconv.FormatInt(expires, 10) + "." + digestJSON([]any{"restore-v1", expires, in.choice, in.digest, base.generation, in.doc, in.refs})
}

func (in *cleanRestore) deadline(now int64, base configurationBase) (int64, bool) {
	first, _, ok := strings.Cut(in.token, ".")
	expires, err := strconv.ParseInt(first, 10, 64)
	return expires, ok && err == nil && expires > now && expires <= now+120 && in.token == in.approval(base, expires)
}

// The LAN listener is bound to the physical device. Match the leaf seen
// and verified by the independent client to this installation. A local
// connection via loopback would not test that listener.
func cleanTLS() bool {
	raw, err := transferCredential("transfer.lan")
	if err != nil {
		return false
	}
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if err != nil || cert.VerifyHostname(network.LANHostname) != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return false
	}
	root, err := os.OpenRoot(transferState)
	if err != nil {
		return false
	}
	defer root.Close()
	files, err := apiReferences(root, transferState)
	if err != nil {
		return false
	}
	for _, f := range files {
		if f.Name == "reference/tls.json" {
			var records map[string]archivedCertificate
			return json.Unmarshal(f.Data, &records) == nil && records["tls-lan"].Fingerprint == fingerprint(cert.Raw)
		}
	}
	return false
}

func (in *cleanRestore) execute(ctx context.Context, m *network.StaticWANManager, base configurationBase, names roles.Resolver, r *readiness) error {
	c := fileCoordinator()
	log, j, err := c.readLog([]string{"foundation"})
	if err != nil || j != nil || coordgate.Blocked() {
		return errCoordBusy
	}
	if !cleanTLS() {
		r.reject("target_lan_tls")
		return nil
	}
	doc, _, err := in.source.project(names)
	if err != nil {
		return err
	}
	in.doc = doc
	if !in.checkReferences(ctx, r) {
		return nil
	}
	if len(r.Changes) == 0 {
		if digestJSON(base.document.Canonical()) != digestJSON(doc) || in.addDDNS {
			r.block("unmatched_target_settings")
		} else {
			r.Stage = "equal"
		}
		return nil
	}
	now := time.Now().Unix()
	raw, err := portable.Encode(doc)
	if err != nil {
		return err
	}
	q := agent.FileCommand{Action: "preview", Document: raw, Base: hex.EncodeToString(base.generation[:]), Expires: now + 120}
	if in.apply {
		expiry, ok := in.deadline(now, base)
		if !ok {
			r.reject("approval_expired_or_changed")
			return nil
		}
		q.Action, q.Key, q.Connection, q.Expires = "apply", in.key, digestJSON([]string{"local-transfer", in.key}), expiry
	}
	if !q.Valid() {
		r.reject("invalid_candidate")
		return nil
	}
	image, meta, err := c.planWithRestore(ctx, m, log, q, in)
	if err != nil {
		r.block("owner_preflight")
		return nil
	}
	if !in.apply {
		r.Approval = in.approval(base, q.Expires)
		r.Stage = "ready"
		return nil
	}
	if err = c.applyPlannedFile(ctx, m, log, q, image, meta); err != nil {
		r.reject("check_operation")
		return nil
	}
	log, j, err = c.readLog([]string{"foundation"})
	if err != nil {
		return err
	}
	result, err := c.fileLookup(q, log, j)
	if err != nil {
		return err
	}
	r.Operation, r.Stage = result.ID, result.Stage
	r.Status = "receipt"
	return nil
}

// An ordinary file merge may retain an unmentioned object. A clean
// transfer must explicitly account for every target profile and rule.
func cleanCompatible(base, doc portable.Document) bool {
	if base.Sections.Devices == nil || doc.Sections.Devices == nil || (base.Sections.Proxy != nil && doc.Sections.Proxy == nil) {
		return false
	}
	ids := map[string]bool{}
	for _, d := range doc.Sections.Devices.Items {
		ids[d.ID] = true
	}
	for _, d := range base.Sections.Devices.Items {
		if !ids[d.ID] {
			return false
		}
	}
	actual, err := fileNetwork(base, doc)
	expected := doc
	expected.Sections.Devices, expected.Sections.Proxy, expected.Sections.Services = nil, nil, nil
	return err == nil && digestJSON(actual.Canonical()) == digestJSON(expected.Canonical())
}
