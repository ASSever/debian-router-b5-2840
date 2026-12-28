package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testBatchID = "0000000000000001aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type reservationFixture struct {
	reservationWriter
	request       ReservationCommit
	read, signals int
	fault         string
}

func newReservationFixture(t *testing.T, fault string) *reservationFixture {
	t.Helper()
	dir := t.TempDir()
	m := &StaticWANManager{configPath: filepath.Join(dir, "wan"), statePath: filepath.Join(dir, "wan-static"), executable: "/agent"}
	f := &reservationFixture{fault: fault}
	base := reservationBase{zone: "lan0", lan: LANConfig{Address: "192.0.2.1/24", PoolStart: "192.0.2.10", PoolEnd: "192.0.2.100"}, entries: []DHCPReservation{
		{"02:00:00:00:00:01", "192.0.2.2"}, {"02:00:00:00:00:02", "192.0.2.3"},
	}}
	if err := os.WriteFile(m.reservationPath(), []byte("02:00:00:00:00:01,192.0.2.2\n02:00:00:00:00:02,192.0.2.3\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lan-dnsmasq.conf"), []byte("interface=lan0\ndhcp-hostsfile="+m.reservationPath()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.request = ReservationCommit{ID: testBatchID, Revision: base.revision(), Batch: ReservationBatch{
		ExpectedZone: "lan0", Destructive: true, Delete: []string{"host-020000000002"},
		Items: []ReservationItem{{MAC: "02:00:00:00:00:01", Address: "192.0.2.4"}, {MAC: "02:00:00:00:00:03", Address: "192.0.2.5"}}}}
	f.reservationWriter = reservationWriter{m, func(context.Context, ReservationBatch) (reservationBase, error) {
		f.read++
		b := base
		_, entries, err := m.readReservations()
		b.entries = entries
		if f.read == 2 && fault == "lease-read" || f.read == 3 && fault == "after-read" {
			return b, ErrReservationsUnavailable
		}
		if f.read == 2 && fault == "lan" {
			b.lan.PoolEnd = "192.0.2.110"
		}
		if f.read == 2 && fault == "new-lease" || f.read == 3 && fault == "late-lease" || fault == "expired" {
			expiry := int64(100)
			if fault == "expired" {
				expiry = 99
			}
			b.leases, _ = parseLANDHCPLeases([]byte(fmt.Sprintf("%d 02:00:00:00:00:07 192.0.2.4 * *\n", expiry)), time.Unix(99, 0))
		}
		return b, err
	}}
	m.run = func(ctx context.Context, path string, args ...string) (string, error) {
		cmd := strings.Join(args, " ")
		switch {
		case path == "/usr/bin/systemd-run":
			if !strings.Contains(cmd, "reservation-revert "+testBatchID) {
				t.Fatal("incorrect timer")
			}
			if fault == "write" {
				return "", os.WriteFile(m.stagePath(testBatchID), []byte("partial"), 0600)
			}
		case strings.Contains(cmd, "ActiveState"):
			if fault == "timer" {
				return "inactive", nil
			}
			return "active", nil
		case strings.Contains(cmd, "MainPID"):
			return "234", nil
		case path == "/usr/bin/journalctl":
			if strings.Contains(cmd, "--output-fields=__CURSOR") {
				return `{"__CURSOR":"start"}`, nil
			}
			if !strings.Contains(cmd, "_PID=234") || !strings.Contains(cmd, "_SYSTEMD_UNIT="+lanDNSUnit) || !strings.Contains(cmd, "--after-cursor=start") {
				t.Fatal("unscoped reload verification")
			}
			if fault == "reader" && f.signals == 1 {
				return "", nil
			}
			return "read " + m.reservationPath(), nil
		case path == "/usr/bin/ss":
			if fault == "socket" && f.signals == 1 {
				return "", nil
			}
			return "udp UNCONN 0 0 0.0.0.0%" + lanDevice(&base.lan) + ":67 *\nudp UNCONN 0 0 192.0.2.1:53 *\ntcp LISTEN 0 0 192.0.2.1:53 *", nil
		case path == "/usr/sbin/dnsmasq":
			data, err := os.ReadFile(m.testPath(testBatchID))
			if err != nil || strings.Count(string(data), "dhcp-host=") != 2 || strings.Contains(cmd, "192.0.2.") {
				t.Fatal("invalid native validation")
			}
			if fault == "parser" {
				return "", ErrReservationsUnavailable
			}
		case strings.Contains(cmd, "--signal=HUP"):
			f.signals++
			if fault == "reload" && f.signals == 1 {
				return "", ErrReservationsUnavailable
			}
			_, err := os.ReadFile(m.reservationPath())
			return "", err
		case strings.Contains(cmd, "stop"):
		default:
			t.Fatal("unexpected service command", path, cmd)
		}
		return "", nil
	}
	return f
}

func TestReservationAtomicGeneration(t *testing.T) {
	f := newReservationFixture(t, "expired")
	out, err := f.commit(t.Context(), f.request)
	if err != nil || out.Stage != "confirmed" || !out.Changed || f.signals != 1 {
		t.Fatal(out, err, f.signals)
	}
	data, info, err := f.checkedHosts()
	if err != nil || info.Mode() != 0640 || string(data) != "02:00:00:00:00:01,192.0.2.4\n02:00:00:00:00:03,192.0.2.5\n" {
		t.Fatal("generation mismatch")
	}
	got, err := f.ReservationResult(testBatchID)
	if err != nil || got != out {
		t.Fatal("lost response", got, err)
	}
	if got, err = f.commit(t.Context(), f.request); err != nil || got != out {
		t.Fatal("duplicate", err)
	}
	f.request.Batch.Items[0].Address = "192.0.2.8"
	if _, err = f.commit(t.Context(), f.request); !errors.Is(err, ErrReservationChanged) {
		t.Fatal("ID reuse accepted")
	}
	noop := ReservationCommit{ID: "0000000000000002" + testBatchID[16:], Revision: out.Revision, Batch: ReservationBatch{ExpectedZone: "lan0", Items: []ReservationItem{}}}
	result, err := f.commit(t.Context(), noop)
	if err != nil || result.Changed || result.Revision != out.Revision || f.signals != 1 {
		t.Fatal("no-op", result, err, f.signals)
	}
	if err = f.RevertReservations(t.Context(), testBatchID); err != nil {
		t.Fatal(err)
	}
	_, after, _ := f.checkedHosts()
	if !os.SameFile(info, after) || f.signals != 1 {
		t.Fatal("stale timer reversed decision")
	}
}

func TestReservationFailureRecovery(t *testing.T) {
	for _, fault := range []string{"write", "parser", "timer", "lease-read", "new-lease", "lan", "reload", "late-lease", "after-read", "socket", "reader"} {
		t.Run(fault, func(t *testing.T) {
			f := newReservationFixture(t, fault)
			before, info, _ := f.checkedHosts()
			if got, err := f.commit(t.Context(), f.request); err == nil || got.Stage == "confirmed" {
				t.Fatal("success on failure", got)
			}
			data, after, err := f.checkedHosts()
			if err != nil || info.Mode() != after.Mode() || string(data) != string(before) {
				t.Fatal("restore failed", err)
			}
			status, err := f.ReservationResult(testBatchID)
			if fault == "timer" {
				if !errors.Is(err, ErrReservationMissing) {
					t.Fatal("journal before timer")
				}
			} else if err != nil || status.Stage != "rolled-back" || status.Revision != f.request.Revision {
				t.Fatal(status, err)
			}
			switch fault {
			case "reload", "late-lease", "after-read", "socket", "reader":
				if f.signals != 2 {
					t.Fatal("missing reload", f.signals)
				}
			default:
				if f.signals != 0 || !os.SameFile(info, after) {
					t.Fatal("changed before validation")
				}
			}
			if err = requireStableNetwork(f.statePath); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReservationInterrupted(t *testing.T) {
	for _, phase := range []string{"partial", "switched", "foreign", "retry"} {
		t.Run(phase, func(t *testing.T) {
			f := newReservationFixture(t, map[string]string{"retry": "reload"}[phase])
			before, info, _ := f.checkedHosts()
			target := []byte("02:00:00:00:00:04,192.0.2.9\n")
			raw, _ := json.Marshal(f.request)
			l := reservationLog{Pending: &reservationUndo{ID: testBatchID, RequestHash: reservationHash(raw), Base: f.request.Revision, Before: before, Mode: info.Mode(), CandidateHash: reservationHash(target), Switching: phase != "partial"}}
			if err := l.save(f.statePath); err != nil {
				t.Fatal(err)
			}
			if err := requireStableNetwork(f.statePath); !errors.Is(err, ErrStaticWANPending) {
				t.Fatal("other writers admitted", err)
			}
			if phase == "partial" {
				if err := os.WriteFile(f.stagePath(testBatchID), target[:4], 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if phase == "foreign" {
					target = []byte("foreign")
				}
				if err := writeAtomicFile(f.reservationPath(), target, info.Mode()); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.recoverBatch(t.Context(), strings.Repeat("b", 48), nil); err != nil {
				t.Fatal(err)
			}
			result, err := f.ReservationResult(testBatchID)
			if err != nil || result.Stage != "applying" {
				t.Fatal("wrong timer touched operation")
			}
			if phase == "retry" {
				err = f.retryRevert(t.Context(), testBatchID)
				if f.signals != 2 {
					t.Fatal("worker did not retry reload")
				}
			} else {
				err = f.recoverBatch(t.Context(), testBatchID, nil)
			}
			data, after, _ := f.checkedHosts()
			if phase == "foreign" {
				if err == nil || string(data) != "foreign" || requireStableNetwork(f.statePath) == nil {
					t.Fatal("foreign generation overwritten")
				}
				return
			}
			if err != nil || string(data) != string(before) || after.Mode() != info.Mode() {
				t.Fatal("restart recovery", err)
			}
			if _, err = os.Stat(f.stagePath(testBatchID)); !os.IsNotExist(err) {
				t.Fatal("partial file not removed")
			}
		})
	}
}
