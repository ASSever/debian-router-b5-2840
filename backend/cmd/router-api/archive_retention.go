package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

var errProtectedCopy = errors.New("protected archive would be removed")
var errRotation = errors.New("archive rotation incomplete")
var errArchiveQuota = errors.New("schedule quota too small")

// Receipts are local evidence, never authority to apply settings. Unknown
// legacy files and interrupted publications carry no assurance of integrity.
type archiveReceipt struct {
	Name      string       `json:"name"`
	SHA       string       `json:"sha256"`
	At        int64        `json:"at"`
	Recipient string       `json:"recipient"`
	Report    backupReport `json:"report"`
}

type scheduledItem struct {
	Name       string        `json:"name"`
	Bytes      int64         `json:"bytes"`
	At         int64         `json:"at"`
	VerifiedAt int64         `json:"verified_at,omitempty"`
	Recipient  string        `json:"recipient,omitempty"`
	Report     *backupReport `json:"report,omitempty"`
}

func readScheduled(root, name string) ([]byte, error) {
	if !autoName.MatchString(name) {
		return nil, errInvalidArchive
	}
	dir := filepath.Join(root, scheduleFolder)
	st, err := os.Lstat(dir)
	if err != nil || !ownedArchiveDir(st) {
		return nil, errInvalidArchive
	}
	d, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	st, err = d.Lstat(name)
	if err != nil || !ownedArchive(st) || st.Size() == 0 {
		return nil, errInvalidArchive
	}
	return agent.ReadBackupFile(d, name, maxSealedBytes)
}

func pinnedReceipt(root string) (archiveReceipt, error) {
	var pin archiveReceipt
	if _, err := os.Lstat(filepath.Join(root, protectionFile)); errors.Is(err, os.ErrNotExist) {
		return pin, nil
	}
	if optionalRecord(root, protectionFile, &pin) != nil || !pin.Report.Decrypted || !pin.Report.Integrity || pin.At <= 0 {
		return archiveReceipt{}, errProtectedCopy
	}
	data, err := readScheduled(root, pin.Name)
	if err != nil || fingerprint(data) != pin.SHA {
		return archiveReceipt{}, errProtectedCopy
	}
	return pin, nil
}

// Recheck a bounded amount per request. A missing or changed receipt
// is never displayed as a verified copy. No arbitrary archive paths.
func describeScheduled(root string, state *scheduleState, files []scheduledFile) {
	pin, err := pinnedReceipt(root)
	if err != nil {
		state.ProtectionError = true
	}
	var checked int64
	for i := len(files) - 1; i >= 0; i-- {
		file := files[i]
		name := filepath.Base(file.path)
		if len(state.Items) >= 64 && pin.Name != name {
			state.Truncated = true
			continue
		}
		item := scheduledItem{Name: name, Bytes: file.size, At: file.info.ModTime().Unix()}
		var record archiveReceipt
		if pin.Name == name {
			item.Report = &pin.Report
			item.Recipient = pin.Recipient
			item.VerifiedAt = pin.At
		} else if checked+file.size <= 64<<20 && optionalRecord(filepath.Dir(file.path), name+".report", &record) == nil && record.Name == name && record.At > 0 && record.Report.Integrity && !record.Report.Decrypted {
			checked += file.size
			data, err := readScheduled(root, name)
			if err == nil && fingerprint(data) == record.SHA {
				item.Recipient = record.Recipient
				item.Report = &record.Report
			}
		}
		state.Items = append(state.Items, item)
	}
	if pin.Name != "" {
		state.Protected = pin.Name
	}
}

// This explicit local operation, separate from checking a copy, authorizes
// replacing the pinned recipient proof only after reading the entire object.
func protectScheduled(name string) error {
	root := proxyStateDirectory()
	if !filepath.IsAbs(root) || !autoName.MatchString(name) {
		return errInvalidArchive
	}
	release, err := stateBarrier(true)
	if err != nil {
		return err
	}
	defer release()
	if _, err = os.Lstat(filepath.Join(root, restoreJournalName)); !errors.Is(err, os.ErrNotExist) {
		return errSnapshotBusy
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pass, err := backupCredential("archive.admin")
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(root, "router.db")+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	if transferAuthorized(ctx, db, pass) != nil {
		return errInvalidArchive
	}
	identity, err := backupCredential("archive.identity")
	if err != nil {
		return err
	}
	return verifyAndPin(ctx, root, name, identity)
}

func verifyAndPin(ctx context.Context, root, name, key string) error {
	id, err := age.ParseX25519Identity(key)
	if err != nil {
		return errInvalidArchive
	}
	data, err := readScheduled(root, name)
	if err != nil {
		return err
	}
	raw, err := openArchive(data, key)
	if err != nil {
		return err
	}
	defer clear(raw)
	report, err := verifiedBackup(ctx, raw, true)
	if err != nil {
		return err
	}
	digest := fingerprint(data)
	reread, err := readScheduled(root, name)
	if err != nil || fingerprint(reread) != digest {
		return errInvalidArchive
	}
	pin := archiveReceipt{name, digest, time.Now().Unix(), fingerprint([]byte(id.Recipient().String())), report}
	return storeRecord(root, protectionFile, pin)
}

func retirementPlan(root string, state scheduleState, files []scheduledFile, newSize int64) ([]scheduledFile, error) {
	quota := int64(state.Config.MiB) << 20
	if newSize > quota || state.Count >= 128 {
		return nil, errArchiveQuota
	}
	pin, err := pinnedReceipt(root)
	if err != nil {
		return nil, err
	}
	count, total := state.Count+1, state.Bytes+newSize
	var remove []scheduledFile
	for _, f := range files {
		if count <= state.Config.Keep && total <= quota {
			break
		}
		if pin.Name == "" {
			return nil, errProtectedCopy
		}
		if filepath.Base(f.path) == pin.Name {
			continue
		}
		if _, err := os.Lstat(f.path + ".report"); errors.Is(err, os.ErrNotExist) {
			// Previous releases had no receipt. Do not silently retire these copies.
			continue
		}
		remove = append(remove, f)
		count--
		total -= f.size
	}
	if count > state.Config.Keep || total > quota {
		return nil, errProtectedCopy
	}
	return remove, nil
}

func checkRetirement(dir string, file scheduledFile) error {
	name := filepath.Base(file.path)
	if !autoName.MatchString(name) || filepath.Dir(file.path) != dir {
		return errRotation
	}
	st, err := os.Lstat(file.path)
	if err != nil || !ownedArchive(st) || !os.SameFile(st, file.info) || st.Size() != file.size || !st.ModTime().Equal(file.info.ModTime()) {
		return errRotation
	}
	// Only retire files we published and can still associate with their receipt.
	var receipt archiveReceipt
	if optionalRecord(dir, name+".report", &receipt) != nil || receipt.Name != name || receipt.Report.Decrypted {
		return errRotation
	}
	data, err := readScheduled(filepath.Dir(dir), name)
	if err != nil || fingerprint(data) != receipt.SHA {
		return errRotation
	}
	return nil
}

func retireScheduled(dir string, files []scheduledFile) error {
	for _, file := range files {
		if err := checkRetirement(dir, file); err != nil {
			return err
		}
		if err := os.Remove(file.path); err != nil {
			return errRotation
		}
		if err := os.Remove(file.path + ".report"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errRotation
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		return errRotation
	}
	defer d.Close()
	if d.Sync() != nil {
		return errRotation
	}
	return nil
}

func backupCredential(name string) (string, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return "", errInvalidArchive
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	st, err := root.Lstat(name)
	if err != nil || !ownedCredential(st) {
		return "", errInvalidArchive
	}
	data, err := agent.ReadBackupFile(root, name, 4096)
	if err != nil {
		return "", err
	}
	defer clear(data)
	return strings.TrimSuffix(string(data), "\n"), nil
}

// The signed-off manifest has already been checked before encryption.
// A read-back of ciphertext is not evidence that the recipient decrypted it.
func publishScheduled(root string, state scheduleState, files []scheduledFile, now time.Time, raw []byte, report backupReport, suffix string) error {
	return publishWithCheckpoints(root, state, files, now, raw, report, suffix, func(string) {})
}

func publishWithCheckpoints(root string, state scheduleState, files []scheduledFile, now time.Time, raw []byte, report backupReport, suffix string, checkpoint func(string)) error {
	recipient, err := age.ParseX25519Recipient(state.Config.Recipient)
	if err != nil {
		return err
	}
	sealed, err := sealArchive(raw, recipient)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("auto-%013d-%s.age", now.UnixMilli(), suffix)
	if !autoName.MatchString(name) {
		return errInvalidArchive
	}
	remove, err := retirementPlan(root, state, files, int64(len(sealed)))
	if err != nil {
		return err
	}
	dir := filepath.Join(root, scheduleFolder)
	if _, err = os.Lstat(filepath.Join(dir, name+".report")); !errors.Is(err, os.ErrNotExist) {
		return errRotation
	}
	for _, file := range remove {
		if err = checkRetirement(dir, file); err != nil {
			return err
		}
	}
	checkpoint("before")
	if err = publishLocal(root, scheduleFolder, name, sealed); err != nil {
		return err
	}
	saved, err := readScheduled(root, name)
	if err != nil || !bytes.Equal(saved, sealed) {
		return errInvalidArchive
	}
	// On a failed publication, retry on the next tick. Never unlink
	// an unexpected replacement or the previously confirmed archive.
	committed := false
	defer func() {
		if committed {
			return
		}
		current, e := readScheduled(root, name)
		if e == nil && bytes.Equal(current, sealed) && os.Remove(filepath.Join(dir, name)) == nil {
			if st, e := os.Lstat(filepath.Join(dir, name+".report")); e == nil && ownedArchive(st) {
				_ = os.Remove(filepath.Join(dir, name+".report"))
			}
		}
	}()
	checkpoint("object")
	receipt := archiveReceipt{name, fingerprint(saved), now.Unix(), fingerprint([]byte(recipient.String())), report}
	if err = storeRecord(dir, name+".report", receipt); err != nil {
		return err
	}
	err = retireScheduled(dir, remove)
	committed = err == nil
	if committed {
		checkpoint("done")
	}
	return err
}
