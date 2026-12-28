package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func testRehearsal(root string) rehearsal {
	return rehearsal{
		state: root, dir: filepath.Join(root, "store"), active: filepath.Join(root, "active"),
		withOwners: func(_ bool, fn func(*network.NetworkTransaction) error) error { return fn(nil) },
		free:       func(string) bool { return true },
		checkpoint: func(string) error { return nil },
	}
}

func checkRehearsal(t *testing.T, c rehearsal, r coordRequest, stage string) coordReply {
	t.Helper()
	got, err := c.run(t.Context(), r)
	if err != nil || got.Stage != stage || got.ID != r.id {
		t.Fatal(r.action, got.Stage, err)
	}
	return got
}

func testRequest(t *testing.T, c rehearsal) coordRequest {
	t.Helper()
	got := checkRehearsal(t, c, coordRequest{action: "inspect"}, "idle")
	r, err := parseRehearsal([]string{"prepare", got.Prefix + "abcdef1234567890", got.Revision})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCoordinatorOneOwner(t *testing.T) {
	c := testRehearsal(t.TempDir())
	req := testRequest(t, c)
	if _, err := os.Lstat(c.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("inspect wrote state")
	}
	other := req
	other.id = req.id[:16] + "2222222222222222"
	start := make(chan struct{})
	var wg sync.WaitGroup
	var results [2]error
	for i, r := range []coordRequest{req, other} {
		wg.Go(func() { <-start; _, results[i] = c.run(t.Context(), r) })
	}
	close(start)
	wg.Wait()
	if results[0] != nil {
		results[0], results[1] = results[1], results[0]
		other, req = req, other
	}
	if results[0] != nil || !errors.Is(results[1], errCoordBusy) {
		t.Fatal(results)
	}
	if _, err := c.run(t.Context(), other); !errors.Is(err, errCoordBusy) {
		t.Fatal(err)
	}
	if state, err := c.run(t.Context(), coordRequest{action: "inspect"}); err != nil || state.ID != req.id || state.Stage != "prepared" {
		t.Fatal("lost ID", err)
	}
	before, _ := os.Stat(c.active)
	checkRehearsal(t, c, req, "prepared")
	checkRehearsal(t, c, coordRequest{action: "status", id: req.id}, "prepared")
	after, _ := os.Stat(c.active)
	if !os.SameFile(before, after) {
		t.Fatal("replay rewrote journal")
	}
	wrong := req
	wrong.revision = strings.Repeat("a", 64)
	if _, err := c.run(t.Context(), wrong); !errors.Is(err, errCoordBusy) {
		t.Fatal(err)
	}
	if _, err := c.run(t.Context(), coordRequest{action: "cancel", id: other.id}); !errors.Is(err, errCoordBusy) {
		t.Fatal(err)
	}
	cancel := coordRequest{action: "cancel", id: req.id}
	one := checkRehearsal(t, c, cancel, "cancelled")
	two := checkRehearsal(t, c, req, "cancelled")
	if !reflect.DeepEqual(one, two) {
		t.Fatal("different decision")
	}
	checkRehearsal(t, c, cancel, "cancelled")
	if _, err := c.run(t.Context(), other); !errors.Is(err, errCoordBusy) {
		t.Fatal("expired prefix accepted")
	}
	if testRequest(t, c).revision == req.revision {
		t.Fatal("reused revision")
	}
}

func TestCoordinatorFaults(t *testing.T) {
	for _, stage := range []string{"before", "journal", "copy-devices", "saved-devices", "copy-wan", "copy-lan", "saved-lan", "last-adapter", "disk", "restore", "stale"} {
		t.Run(stage, func(t *testing.T) {
			c := testRehearsal(t.TempDir())
			req := testRequest(t, c)
			c.checkpoint = func(where string) error {
				if where == stage {
					return syscall.ENOSPC
				}
				return nil
			}
			want := errCoordSnapshot
			switch stage {
			case "disk":
				c.free = func(string) bool { return false }
				want = errCoordSpace
			case "restore":
				if err := os.WriteFile(filepath.Join(c.state, restoreJournalName), []byte("unknown"), 0600); err != nil {
					t.Fatal(err)
				}
				want = errCoordBusy
			case "stale":
				c.withOwners = func(_ bool, fn func(*network.NetworkTransaction) error) error {
					return fn(&network.NetworkTransaction{BaseRevision: 1})
				}
				want = errCoordBusy
			}
			if _, err := c.run(t.Context(), req); !errors.Is(err, want) {
				t.Fatal(err)
			}
			for _, path := range []string{c.work(), c.active} {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("leftover", path)
				}
			}
			unlock, err := lockState(c.state, true)
			if err != nil {
				t.Fatal(err)
			}
			unlock()
			if stage != "disk" && stage != "before" && stage != "restore" && stage != "stale" {
				checkRehearsal(t, c, req, "cancelled")
			}
		})
	}
}

// Terminate the real writer process without running any defers. The
// surviving process can use only the on-disk ID and recovery plan.
func TestCoordinatorCrash(t *testing.T) {
	if stop := os.Getenv("B5_TEST_COORD_EXIT"); stop != "" {
		c := testRehearsal(os.Getenv("B5_TEST_COORD_ROOT"))
		req := testRequest(t, c)
		c.checkpoint = func(phase string) error {
			if phase == stop {
				os.Exit(77)
			}
			return nil
		}
		checkRehearsal(t, c, req, "prepared")
		checkRehearsal(t, c, coordRequest{action: "cancel", id: req.id}, "cancelled")
		t.Fatal("missing checkpoint")
	}
	for _, phase := range []string{"before", "journal", "saved-devices", "saved-wan", "saved-lan", "prepared", "cancelling", "decision"} {
		t.Run(phase, func(t *testing.T) {
			c := testRehearsal(t.TempDir())
			req := testRequest(t, c)
			bin, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			proc := exec.CommandContext(t.Context(), bin, "-test.run=^TestCoordinatorCrash$")
			proc.Env = append(os.Environ(), "B5_TEST_COORD_ROOT="+c.state, "B5_TEST_COORD_EXIT="+phase)
			output, err := proc.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 77 {
				t.Fatalf("%v %s", err, output)
			}
			if phase == "before" {
				if testRequest(t, c) != req {
					t.Fatal("changed before claim")
				}
				return
			}
			stage := "preparing"
			switch phase {
			case "prepared":
				stage = "prepared"
			case "cancelling", "decision":
				stage = "cancelling"
			}
			checkRehearsal(t, c, req, stage)
			checkRehearsal(t, c, coordRequest{action: "cancel", id: req.id}, "cancelled")
			checkRehearsal(t, c, req, "cancelled")
			checkRehearsal(t, c, coordRequest{action: "inspect"}, "idle")
		})
	}
}

func TestCoordinatorCorruption(t *testing.T) {
	for _, kind := range []string{"snapshot", "unknown", "version", "order", "extra", "check", "mode", "link", "receipt", "lost-receipt"} {
		t.Run(kind, func(t *testing.T) {
			c := testRehearsal(t.TempDir())
			req := testRequest(t, c)
			checkRehearsal(t, c, req, "prepared")
			var j coordJournal
			if err := readCoord(c.active, &j); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "snapshot":
				err = os.WriteFile(filepath.Join(c.work(), "wan"), []byte("corrupt"), 0600)
			case "unknown":
				j.Stage = "executing"
				err = saveCoord(c.active, j)
			case "version":
				j.Version++
				err = saveCoord(c.active, j)
			case "order":
				j.Undo = []string{"../unowned"}
				err = saveCoord(c.active, j)
			case "extra":
				b, e := os.ReadFile(c.active)
				if e != nil {
					t.Fatal(e)
				}
				err = os.WriteFile(c.active, append(b[:len(b)-1], []byte(`,"x":1}`)...), 0600)
			case "check":
				err = os.WriteFile(c.active, []byte("{"), 0600)
			case "mode":
				err = os.Chmod(c.active, 0644)
			case "link":
				err = os.Link(c.active, filepath.Join(c.state, "other"))
			case "lost-receipt":
				err = os.Remove(filepath.Join(c.dir, "decisions"))
			case "receipt":
				err = os.WriteFile(filepath.Join(c.dir, "decisions"), []byte("{}"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.run(t.Context(), req); !errors.Is(err, errCoordRecovery) {
				t.Fatal("corrupt replay", err)
			}
			if kind != "snapshot" {
				if _, err := c.run(t.Context(), coordRequest{action: "cancel", id: req.id}); !errors.Is(err, errCoordRecovery) {
					t.Fatal("unknown journal removed", err)
				}
			}
			if _, err := os.Lstat(c.active); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCoordinatorOnlyLocalRehearsal(t *testing.T) {
	for _, args := range [][]string{nil, {"apply"}, {"prepare", "../x", "a"}, {"cancel", "a"}, {"inspect", "path"}, {"status", strings.Repeat("A", 32)}, {"prepare", strings.Repeat("a", 32), strings.Repeat("X", 64)}} {
		if _, err := parseRehearsal(args); !errors.Is(err, errCoordInput) {
			t.Fatal("invalid command", args)
		}
	}
}
