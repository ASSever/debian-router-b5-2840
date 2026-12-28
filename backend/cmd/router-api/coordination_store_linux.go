package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

const maxCoordReceipts = 64

// A pending record is authoritative until the terminal receipt and
// cleanup have both reached disk. No paths or commands are deserialized.
type coordJournal struct {
	File                *fileDecision `json:",omitempty"`
	RequestDigest       string        `json:",omitempty"`
	Version             int
	ID, Revision, Stage string
	Order, Undo         []string
	Hashes              []string
	OriginBoot          string       `json:",omitempty"`
	Original            *bool        `json:",omitempty"`
	Services            bool         `json:",omitempty"`
	Foundation          bool         `json:",omitempty"`
	BaseRevision        uint64       `json:",omitempty"`
	Window              *trialWindow `json:",omitempty"`
}
type coordReceipt struct {
	File          *fileDecision `json:",omitempty"`
	ID, Revision  string
	RequestDigest string `json:",omitempty"`
	Outcome       string `json:",omitempty"`
}
type coordLog struct {
	Version int
	Next    uint64
	Closed  []coordReceipt
}
type coordEnvelope struct {
	Body   json.RawMessage
	Digest string
}

func (j coordJournal) reply() coordReply {
	r := coordReply{Stage: j.Stage, ID: j.ID, Revision: j.Revision, Owners: j.Order}
	if j.Window != nil {
		r.DeadlineUS = j.Window.DeadlineUS
	}
	return r
}

func digestJSON(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func saveCoord(path string, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return privilegedagent.SaveRestoreJSON(path, coordEnvelope{body, digestJSON(body)})
}

func coordOwned(info os.FileInfo, dir bool) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() {
		return false
	}
	if dir {
		return info.Mode() == os.ModeDir|0700
	}
	return info.Mode() == 0600 && st.Nlink == 1
}

func readCoordBytes(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !coordOwned(info, false) || info.Size() > limit {
		return nil, errCoordRecovery
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errCoordRecovery
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, errCoordRecovery
	}
	return data, nil
}

// Require the exact canonical encoding as well as a checksum. A duplicate
// key or an unknown future field must not silently change the decision.
func readCoord(path string, value any) error {
	data, err := readCoordBytes(path, 128<<10)
	if err != nil {
		return err
	}
	var envelope coordEnvelope
	if json.Unmarshal(data, &envelope) != nil || json.Unmarshal(envelope.Body, value) != nil {
		return errCoordRecovery
	}
	body, err := json.Marshal(value)
	if err != nil {
		return errCoordRecovery
	}
	want, err := json.Marshal(coordEnvelope{body, digestJSON(body)})
	if err != nil || !bytes.Equal(data, want) {
		return errCoordRecovery
	}
	return nil
}

func (c rehearsal) readLog(owners []string) (coordLog, *coordJournal, error) {
	var log coordLog
	fail := func() (coordLog, *coordJournal, error) { return coordLog{}, nil, errCoordRecovery }
	dir, err := os.Lstat(c.dir)
	if errors.Is(err, os.ErrNotExist) {
		if _, err = os.Lstat(c.active); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
		return coordLog{Version: 1, Next: 1}, nil, nil
	}
	if err != nil || !coordOwned(dir, true) {
		return fail()
	}
	if err = readCoord(filepath.Join(c.dir, "decisions"), &log); err != nil {
		return fail()
	}
	if log.Version != 1 || log.Next == 0 || log.Next >= 1<<63 || c.foundation && log.Next >= 1<<60 || c.services && log.Next >= 1<<61 || uint64(len(log.Closed)) != min(log.Next-1, uint64(maxCoordReceipts)) {
		return fail()
	}
	for i, r := range log.Closed {
		seq := log.Next - uint64(len(log.Closed)-i)
		if !privilegedagent.ValidRestoreID(r.ID) || r.ID[:16] != c.prefix(seq) || !validRevision(r.Revision) || !c.validOutcome(r.Outcome) || !c.validRequestDigest(r.RequestDigest) || (r.File != nil) != c.file || c.file && !r.File.validReceipt() {
			return fail()
		}
	}
	var j coordJournal
	err = readCoord(c.active, &j)
	if errors.Is(err, os.ErrNotExist) {
		if _, err = os.Lstat(c.work()); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
		return log, nil, nil
	}
	if err != nil || j.Version != 1 || !privilegedagent.ValidRestoreID(j.ID) || !validRevision(j.Revision) || !slices.Equal(j.Order, owners) {
		return fail()
	}
	back := slices.Clone(owners)
	slices.Reverse(back)
	if !slices.Equal(j.Undo, back) {
		return fail()
	}
	if (j.File != nil) != c.file || c.file && !j.File.valid() || !c.validMode(j) || (j.ID[:16] != c.prefix(log.Next) && !(j.closed() && log.contains(j))) {
		return fail()
	}
	switch j.Stage {
	case "preparing", "cancelling":
		if len(j.Hashes) != 0 {
			return fail()
		}
	case "prepared", "arming", "applying", "waiting", "reverting", "confirmed", "rolled-back":
		if len(j.Hashes) != len(owners) {
			return fail()
		}
		for _, hash := range j.Hashes {
			if !validRevision(hash) {
				return fail()
			}
		}
	default:
		return fail()
	}
	return log, &j, nil
}

func (l coordLog) contains(j coordJournal) bool {
	return len(l.Closed) > 0 && reflect.DeepEqual(l.Closed[len(l.Closed)-1], j.receipt())
}

func (c rehearsal) work() string { return filepath.Join(c.dir, "scratch") }

func syncCoordDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (c rehearsal) initStore() error {
	info, err := os.Lstat(c.dir)
	if err == nil && coordOwned(info, true) {
		return nil // readLog already checked the required receipt ledger.
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errCoordRecovery
	}
	// Publish a complete store. A missing ledger must never reset the ID
	// sequence, even if the previous writer died during initialization.
	parent := filepath.Dir(c.dir)
	tmp, err := os.MkdirTemp(parent, ".coord-init-")
	if err != nil {
		return err
	}
	ledger := filepath.Join(tmp, "decisions")
	if err = saveCoord(ledger, coordLog{Version: 1, Next: 1}); err == nil {
		err = os.Rename(tmp, c.dir)
	}
	if err != nil {
		_ = os.Remove(ledger)
		_ = os.Remove(tmp)
		return err
	}
	return syncCoordDir(parent)
}

// Only the fixed, validated owners can own scratch data. Preserve an
// unexpected file for the operator instead of recursively removing it.
func (c rehearsal) discard(j *coordJournal) error {
	dir := c.work()
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return syncCoordDir(c.dir)
	}
	if err != nil || !coordOwned(info, true) {
		return errCoordRecovery
	}
	for _, name := range j.Undo {
		path := filepath.Join(dir, name)
		if info, err := os.Lstat(path); err == nil {
			if !coordOwned(info, false) {
				return errCoordRecovery
			}
			if err = os.Remove(path); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err = os.Remove(dir); err != nil {
		return err
	}
	return syncCoordDir(c.dir)
}

func (c rehearsal) cancel(log coordLog, j *coordJournal) (coordReply, error) {
	var empty coordReply
	if j.Stage != "cancelling" {
		j.Stage = "cancelling"
		j.Hashes = nil
		if saveCoord(c.active, j) != nil || c.checkpoint("cancelling") != nil {
			return empty, errCoordRecovery
		}
	}
	return c.finish(log, j)
}

func (c rehearsal) finish(log coordLog, j *coordJournal) (coordReply, error) {
	var empty coordReply
	if !j.closed() {
		return empty, errCoordRecovery
	}
	if c.discard(j) != nil {
		return empty, errCoordRecovery
	}
	if !log.contains(*j) {
		log.Next++
		log.Closed = append(log.Closed, j.receipt())
		if len(log.Closed) > maxCoordReceipts {
			log.Closed = log.Closed[1:]
		}
		if saveCoord(filepath.Join(c.dir, "decisions"), log) != nil || c.checkpoint("decision") != nil {
			return empty, errCoordRecovery
		}
	}
	if j.Window != nil && c.trial.disarm(*j) != nil {
		return empty, errCoordRecovery
	}
	if privilegedagent.WriteRestoreFile(c.active, privilegedagent.RestoreFile{}) != nil {
		return empty, errCoordRecovery
	}
	return j.receipt().reply(), nil
}
