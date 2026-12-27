package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"filippo.io/age"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

// This is an offline intake store. Its decision is local to the destination,
// never taken from an archive. There is no link to a running service.
type vaultDecision struct {
	Current   string   `json:"current"`
	Previous  string   `json:"previous"`
	Revoked   []string `json:"revoked,omitempty"`
	Recipient string   `json:"recipient"`
	Denied    []string `json:"denied,omitempty"`
}

// Local revocation survives re-encryption for this recipient. Do not put
// a password verifier into a public snapshot. The receiver's private key
// stays outside this store and this index never travels with an archive.
func (o recoveredOwners) tags(identity *age.X25519Identity) []string {
	var tags []string
	add := func(kind, value string) {
		if value == "" {
			return
		}
		h := hmac.New(sha256.New, []byte(identity.String()))
		h.Write([]byte("b5/transfer/revocation/v1/" + kind + "\x00"))
		h.Write([]byte(value))
		tags = append(tags, hex.EncodeToString(h.Sum(nil)))
	}
	if o.PPPoE != nil {
		add("ppp", o.PPPoE.Password)
	}
	if o.Catalog != nil {
		for _, feed := range o.Catalog.Feeds {
			add("feed", feed)
		}
		for _, srv := range o.Catalog.Servers {
			add("transport", srv.Credential)
			add("obfs", srv.Options["obfs-password"])
		}
	}
	for _, p := range o.DDNS {
		if p.Credentials != nil {
			add("ddns", p.Credentials.Password)
		}
	}
	if o.MQTT != nil {
		add("mqtt", o.MQTT.Credentials.Password)
	}
	add("wg-server", o.WireGuard.ServerKey)
	add("wg-client", o.ClientPublic)
	slices.Sort(tags)
	return slices.Compact(tags)
}

const decisionFile = "selection"

type transferStore struct {
	root       *os.Root
	directory  *os.File
	decision   vaultDecision
	checkpoint func(string) error
}

func privateFile(info os.FileInfo, uid uint32) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode() == 0600 && st.Nlink == 1 && st.Uid == uid
}
func validDigest(id string) bool {
	raw, err := hex.DecodeString(id)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == id
}

func openStore(path string) (*transferStore, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !filepath.IsAbs(path) || resolved != path {
		return nil, errInvalidArchive
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	v := &transferStore{root: root, directory: dir}
	info, err := dir.Stat()
	if err != nil || info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
		syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		v.close()
		return nil, errInvalidArchive
	}
	if _, err = root.Lstat(decisionFile); errors.Is(err, os.ErrNotExist) {
		return v, nil
	}
	raw, err := v.read(decisionFile, 128<<10)
	if err != nil || !canonicalRecord(raw, &v.decision) {
		v.close()
		return nil, errInvalidArchive
	}
	d := v.decision
	if !validDigest(d.Recipient) || (d.Current != "" && d.Current == d.Previous) || slices.Contains(d.Revoked, d.Current) || slices.Contains(d.Revoked, d.Previous) || slices.Contains(d.Denied, "") {
		v.close()
		return nil, errInvalidArchive
	}
	for _, id := range slices.Concat([]string{d.Current, d.Previous}, d.Revoked, d.Denied) {
		if id != "" && !validDigest(id) {
			v.close()
			return nil, errInvalidArchive
		}
	}
	return v, nil
}

func (v *transferStore) close() { v.directory.Close(); v.root.Close() }
func (v *transferStore) read(name string, limit int64) ([]byte, error) {
	info, err := v.root.Lstat(name)
	if err != nil || !privateFile(info, uint32(os.Geteuid())) {
		return nil, errInvalidArchive
	}
	return agent.ReadBackupFile(v.root, name, limit)
}

func (v *transferStore) step(point string) error {
	if v.checkpoint == nil {
		return nil
	}
	return v.checkpoint(point)
}

// At rest even the unfinished object is ciphertext or non-secret selection
// metadata. A crash before selection leaves an unselected immutable object.
// The rename of the small selection file is the only commit point.
func (v *transferStore) publish(name string, body []byte) error {
	if err := v.step("before-" + name); err != nil {
		return err
	}
	tmp := ".pending-" + rand.Text()
	f, err := v.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer v.root.Remove(tmp)
	split := len(body) / 2
	_, err = f.Write(body[:split])
	if err == nil {
		err = v.step("partial-" + name)
	}
	if err == nil {
		_, err = f.Write(body[split:])
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	check, err := v.read(tmp, int64(len(body)))
	if err != nil || !bytes.Equal(body, check) {
		return errInvalidArchive
	}
	if err = v.root.Rename(tmp, name); err != nil {
		return err
	}
	if err = v.directory.Sync(); err != nil {
		return err
	}
	return v.step("after-" + name)
}

func (v *transferStore) saveCiphertext(data []byte) (string, error) {
	id := fingerprint(data)
	if len(data) == 0 || len(data) > maxSealedBytes || slices.Contains(v.decision.Revoked, id) {
		return "", errInvalidArchive
	}
	name := id + ".age"
	if _, err := v.root.Lstat(name); errors.Is(err, os.ErrNotExist) {
		if err = v.publish(name, data); err != nil {
			return "", err
		}
	}
	saved, err := v.read(name, maxSealedBytes)
	if err != nil || !bytes.Equal(saved, data) {
		return "", errInvalidArchive
	}
	return id, nil
}

func (v *transferStore) decide(d vaultDecision) error {
	data, err := json.Marshal(d)
	if err != nil || len(data) > 128<<10 {
		return errInvalidArchive
	}
	err = v.publish(decisionFile, data)
	// An error following rename does not imply the old pointer survived.
	// Reconcile memory with disk and report an uncertain commit explicitly.
	actual, readErr := v.read(decisionFile, 128<<10)
	if err != nil {
		if readErr == nil && bytes.Equal(actual, data) {
			v.decision = d
			return errDecisionUnknown
		}
		old, _ := json.Marshal(v.decision)
		if readErr == nil && bytes.Equal(actual, old) {
			return err
		}
		if _, statErr := v.root.Lstat(decisionFile); v.decision.Recipient == "" && errors.Is(statErr, os.ErrNotExist) {
			return err
		}
		return errDecisionUnknown
	}
	if readErr != nil || !bytes.Equal(actual, data) {
		return errDecisionUnknown
	}
	v.decision = d
	return nil
}

// Retain the other pointer only if we can prove that it does not
// depend on any of the revoked records. The same credential can appear
// in independently encrypted generations.
func (v *transferStore) allowedGeneration(ctx context.Context, id string, identity *age.X25519Identity, d vaultDecision) string {
	if id == "" || slices.Contains(d.Revoked, id) {
		return ""
	}
	body, err := v.read(id+".age", maxSealedBytes)
	if err != nil {
		return ""
	}
	o, err := openTransfer(ctx, body, identity, id)
	if err != nil {
		return ""
	}
	for _, tag := range o.tags(identity) {
		if slices.Contains(d.Denied, tag) {
			return ""
		}
	}
	return id
}

func (v *transferStore) admit(ctx context.Context, mode string, input []byte, identity *age.X25519Identity, approved string) (recoveredOwners, error) {
	d := v.decision
	if identity == nil || !validDigest(approved) || slices.Contains(d.Revoked, approved) {
		return recoveredOwners{}, errInvalidArchive
	}
	recipient := fingerprint([]byte(identity.Recipient().String()))
	if d.Recipient != "" && d.Recipient != recipient {
		return recoveredOwners{}, errInvalidArchive
	}
	switch mode {
	case "verify", "rollback", "revoke":
		id := d.Current
		if mode == "rollback" {
			id = d.Previous
		}
		if mode == "revoke" && d.Previous == approved {
			id = d.Previous
		}
		if id != approved {
			return recoveredOwners{}, errInvalidArchive
		}
		var err error
		input, err = v.read(id+".age", maxSealedBytes)
		if err != nil {
			return recoveredOwners{}, err
		}
	case "receive", "check":
	default:
		return recoveredOwners{}, errInvalidArchive
	}
	owners, err := openTransfer(ctx, input, identity, approved)
	if err != nil {
		return recoveredOwners{}, err
	}
	tags := owners.tags(identity)
	if len(tags) == 0 {
		return recoveredOwners{}, errInvalidArchive
	}
	if mode == "revoke" {
		d.Revoked = append(slices.Clone(d.Revoked), approved)
		d.Denied = slices.Concat(d.Denied, tags)
		slices.Sort(d.Denied)
		d.Denied = slices.Compact(d.Denied)
		d.Current = v.allowedGeneration(ctx, d.Current, identity, d)
		d.Previous = v.allowedGeneration(ctx, d.Previous, identity, d)
		return recoveredOwners{}, v.decide(d)
	}
	for _, tag := range tags {
		if slices.Contains(d.Denied, tag) {
			return recoveredOwners{}, errInvalidArchive
		}
	}
	if mode == "verify" || mode == "check" {
		return owners, nil
	}
	if mode == "receive" {
		if _, err = v.saveCiphertext(input); err != nil {
			return recoveredOwners{}, err
		}
	}
	if d.Current != approved {
		d.Recipient = recipient
		if d.Current != "" || d.Previous == approved {
			d.Previous = d.Current
		}
		d.Current = approved
		if err = v.decide(d); err != nil {
			return recoveredOwners{}, err
		}
	}
	return owners, nil
}
