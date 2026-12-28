package network

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Prefix retries with the next durable sequence. Even after an outcome
// ages out of the bounded history, its ID cannot be submitted as new.
const reservationHistory = 64

var reservationIDPattern = regexp.MustCompile("^[0-9a-f]{48}$")
var reservationDigest = regexp.MustCompile("^[0-9a-f]{64}$")

type ReservationCommit struct {
	ID       string           `json:"id"`
	Revision string           `json:"revision"`
	Batch    ReservationBatch `json:"batch"`
}

func ValidReservationID(id string) bool { return reservationIDPattern.MatchString(id) }

func (c ReservationCommit) CheckShape() error {
	if !ValidReservationID(c.ID) || !reservationDigest.MatchString(c.Revision) ||
		c.Batch.ExpectedZone == "" || c.Batch.Target != nil {
		return ErrReservationInvalid
	}
	return c.Batch.CheckShape()
}

type ReservationOutcome struct {
	ID       string `json:"id"`
	Stage    string `json:"stage"`
	Revision string `json:"revision,omitempty"`
	Changed  bool   `json:"changed"`
}

type reservationReceipt struct {
	Outcome     ReservationOutcome
	RequestHash string
}

type reservationUndo struct {
	ID            string
	RequestHash   string
	Before        []byte
	Mode          os.FileMode
	Base          string
	CandidateHash string
	Switching     bool
}

type reservationLog struct {
	Sequence uint64
	Results  []reservationReceipt
	Pending  *reservationUndo
}

func reservationHash(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func (l reservationLog) prefix() string  { return fmt.Sprintf("%016x", l.Sequence+1) }
func reservationLogPath(state string) string {
	return filepath.Join(filepath.Dir(state), "dhcp-batch.json")
}

func loadReservationLog(state string) (reservationLog, error) {
	var l reservationLog
	data, exists, info, err := readStaticWANFile(reservationLogPath(state))
	if err != nil || !exists {
		return l, err
	}
	if info.Mode().Perm() != 0600 || json.Unmarshal(data, &l) != nil || l.Sequence == ^uint64(0) ||
		len(l.Results) != int(min(l.Sequence, reservationHistory)) || l.Sequence == 0 && l.Pending == nil {
		return l, errJournalUnavailable
	}
	for i, r := range l.Results {
		o := r.Outcome
		seq := l.Sequence - uint64(len(l.Results)-1-i)
		if !ValidReservationID(o.ID) || !strings.HasPrefix(o.ID, fmt.Sprintf("%016x", seq)) ||
			!reservationDigest.MatchString(r.RequestHash) || !reservationDigest.MatchString(o.Revision) ||
			(o.Stage != "confirmed" && o.Stage != "rolled-back") {
			return l, errJournalUnavailable
		}
	}
	if p := l.Pending; p != nil {
		_, _, err := parseReservationFile(p.Before)
		if err != nil || !ValidReservationID(p.ID) || !strings.HasPrefix(p.ID, l.prefix()) ||
			!reservationDigest.MatchString(p.RequestHash) || !reservationDigest.MatchString(p.Base) ||
			!reservationDigest.MatchString(p.CandidateHash) || !validHostsMode(p.Mode) {
			return l, errJournalUnavailable
		}
	}
	return l, nil
}

func validHostsMode(mode os.FileMode) bool {
	return mode == mode.Perm() && mode&0600 == 0600 && mode&0133 == 0
}

func (l reservationLog) save(state string) error { return writeJSONFile(reservationLogPath(state), l) }

func (l reservationLog) finish(state string, r reservationReceipt) error {
	l.Pending = nil
	l.Sequence++
	l.Results = append(l.Results, r)
	if len(l.Results) > reservationHistory {
		l.Results = l.Results[1:]
	}
	return l.save(state)
}

func (l reservationLog) find(id string) (reservationReceipt, error) {
	for _, r := range l.Results {
		if r.Outcome.ID == id {
			return r, nil
		}
	}
	if l.Pending != nil && l.Pending.ID == id {
		return reservationReceipt{ReservationOutcome{ID: id, Stage: "applying"}, l.Pending.RequestHash}, nil
	}
	return reservationReceipt{}, ErrReservationMissing
}

// The log is atomically replaced under wan.lock. A disconnected client
// can poll a pending operation without waiting on the writer's lock.
func (m *StaticWANManager) ReservationResult(id string) (ReservationOutcome, error) {
	if !ValidReservationID(id) {
		return ReservationOutcome{}, ErrReservationInvalid
	}
	l, err := loadReservationLog(m.statePath)
	if err != nil {
		return ReservationOutcome{}, err
	}
	r, err := l.find(id)
	return r.Outcome, err
}
