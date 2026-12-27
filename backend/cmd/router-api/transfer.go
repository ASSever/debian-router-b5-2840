package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"time"

	"filippo.io/age"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/mqtt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

var errDecisionUnknown = errors.New("transfer decision needs verification")

// No catch-all files, paths, actions, activation flags or prior generations.
// Only this separately authorized container can carry private owner records.
type ownerMaterial struct {
	PPPoE     []byte              `json:"pppoe,omitempty"`
	Catalog   *proxy.Subscription `json:"subscription,omitempty"`
	DDNS      *ddns.Transfer      `json:"ddns,omitempty"`
	MQTT      *mqtt.Transfer      `json:"mqtt,omitempty"`
	WireGuard vpn.Transfer        `json:"wireguard"`
}

type transferEnvelope struct {
	Version   int           `json:"version"`
	Recipient string        `json:"recipient"`
	Snapshot  []byte        `json:"snapshot"`
	Material  ownerMaterial `json:"material"`
}

// Only the owners' narrow, checked types can leave the reader in memory.
// Recovered state is never passed to a live writer during import or check.
type recoveredOwners struct {
	PPPoE        *network.PPPoEConfig
	Catalog      *proxy.Subscription
	DDNS         []ddns.Change
	MQTT         *mqtt.Change
	WireGuard    vpn.Transfer
	ClientPublic string
}

func (m ownerMaterial) classes() []string {
	var result []string
	if m.PPPoE != nil {
		result = append(result, "pppoe")
	}
	if m.Catalog != nil {
		result = append(result, "subscription")
	}
	if m.DDNS != nil {
		result = append(result, "ddns")
	}
	if m.MQTT != nil {
		result = append(result, "mqtt")
	}
	if m.WireGuard.ServerKey != "" {
		result = append(result, "wg-server")
	}
	if m.WireGuard.ClientConfig != "" {
		result = append(result, "wg-client")
	}
	slices.Sort(result)
	return result
}

func (m ownerMaterial) recover(files map[string][]byte) (recoveredOwners, error) {
	var out recoveredOwners
	classes := m.classes()
	if len(classes) == 0 || !slices.Equal(classes, expectedPrivate(files)) {
		return recoveredOwners{}, errInvalidArchive
	}
	if m.PPPoE != nil {
		source, err := roles.ParseSnapshot(files["reference/roles.json"])
		if err != nil {
			return recoveredOwners{}, errInvalidArchive
		}
		ref, err := network.ReadPPPoEReference(m.PPPoE, source.WAN)
		data, _ := json.Marshal(ref)
		if err != nil || !bytes.Equal(data, files[pppReference]) {
			return recoveredOwners{}, errInvalidArchive
		}
		value, err := network.RecoverPPPoE(m.PPPoE, source.WAN)
		if err != nil {
			return recoveredOwners{}, errInvalidArchive
		}
		out.PPPoE = &value
	}
	if m.Catalog != nil {
		private, err := json.Marshal(m.Catalog)
		if err != nil {
			return recoveredOwners{}, errInvalidArchive
		}
		defer clear(private)
		s, err := proxy.TransferCatalog(private)
		if err != nil {
			return recoveredOwners{}, errInvalidArchive
		}
		ref, err := s.Reference()
		data, _ := json.Marshal(ref)
		if err != nil || !bytes.Equal(data, files[subscriptionReference]) {
			return recoveredOwners{}, errInvalidArchive
		}
		out.Catalog = &s
	}
	if m.DDNS != nil {
		changes, err := m.DDNS.Recover(files["reference/ddns.json"])
		if err != nil {
			return recoveredOwners{}, errInvalidArchive
		}
		out.DDNS = changes
	}
	if m.MQTT != nil {
		change, err := m.MQTT.Recover(files["reference/mqtt.json"])
		if err != nil {
			return recoveredOwners{}, errInvalidArchive
		}
		out.MQTT = &change
	}
	if m.WireGuard != (vpn.Transfer{}) {
		if m.WireGuard.Recover(files["reference/wireguard.json"]) != nil {
			return recoveredOwners{}, errInvalidArchive
		}
		out.WireGuard = m.WireGuard
		var ref struct {
			Public string `json:"client_public"`
		}
		if json.Unmarshal(files["reference/wireguard.json"], &ref) != nil {
			return recoveredOwners{}, errInvalidArchive
		}
		out.ClientPublic = ref.Public
	}
	return out, nil
}

func fingerprint(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func transferRecipient(encoded, pin string) (*age.X25519Recipient, error) {
	recipient, err := age.ParseX25519Recipient(encoded)
	if err != nil || recipient.String() != encoded || fingerprint([]byte(encoded)) != pin {
		return nil, errInvalidArchive
	}
	return recipient, nil
}

// The state and API locks cover both reads. Owner account rotations can
// change a credential even when its reference did not change.
func captureTransfer(ctx context.Context, db *sql.DB, now time.Time, recipient *age.X25519Recipient, load func(context.Context) ([]agent.BackupConfig, ownerMaterial, error)) ([]byte, error) {
	var material ownerMaterial
	calls := 0
	var snapshot bytes.Buffer
	defer func() { clear(snapshot.Bytes()) }()
	err := captureSnapshot(ctx, db, &snapshot, now, true, func(ctx context.Context) ([]agent.BackupConfig, error) {
		configs, item, err := load(ctx)
		if err != nil {
			return nil, err
		}
		if calls > 0 && !reflect.DeepEqual(material, item) {
			return nil, errSnapshotBusy
		}
		material = item
		calls++
		return configs, nil
	})
	if err != nil || calls != 2 || recipient == nil {
		return nil, errInvalidArchive
	}
	archive, err := parseRestoreArchive(ctx, snapshot.Bytes(), "")
	if err != nil {
		return nil, errInvalidArchive
	}
	if _, err = material.recover(archive.resources); err != nil {
		return nil, errInvalidArchive
	}
	env := transferEnvelope{1, recipient.String(), snapshot.Bytes(), material}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, errInvalidArchive
	}
	defer clear(raw)
	return sealArchive(raw, recipient)
}

func openTransfer(ctx context.Context, body []byte, identity *age.X25519Identity, approved string) (recoveredOwners, error) {
	if identity == nil || len(body) == 0 || len(body) > maxSealedBytes || approved != fingerprint(body) {
		return recoveredOwners{}, errInvalidArchive
	}
	reader, err := age.Decrypt(bytes.NewReader(body), identity)
	if err != nil {
		return recoveredOwners{}, errInvalidArchive
	}
	raw, err := io.ReadAll(io.LimitReader(reader, maxRestoreBytes+1))
	defer clear(raw)
	if err != nil || len(raw) > maxRestoreBytes {
		return recoveredOwners{}, errInvalidArchive
	}
	var env transferEnvelope
	if !canonicalRecord(raw, &env) || env.Version != 1 || env.Recipient != identity.Recipient().String() {
		return recoveredOwners{}, errInvalidArchive
	}
	defer clear(env.Snapshot)
	a, err := parseRestoreArchive(ctx, env.Snapshot, "")
	if err != nil || a.format.Version != 5 {
		return recoveredOwners{}, errInvalidArchive
	}
	return env.Material.recover(a.resources)
}
