package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

var initialBoot, _ = network.CurrentRestoreBoot()

func trialTest(root string) rehearsal {
	c := testRehearsal(root)
	pass := func(coordJournal) error { return nil }
	c.trial = &trialSystem{
		now:       func() (string, int64, error) { return initialBoot, 1000, nil },
		available: func(string) error { return nil }, arm: pass, ready: pass, disarm: pass,
	}
	return c
}

func trialOp(action string, req coordRequest) coordRequest {
	return coordRequest{action: action, id: req.id}
}

func expectTrialValue(t *testing.T, c rehearsal, want bool) {
	t.Helper()
	got, err := c.fixture()
	if err != nil || got != want {
		t.Fatal("unexpected state", got, err)
	}
}

func TestCoordinatorTimerDenied(t *testing.T) {
	for _, stage := range []string{"occupied", "start", "readback", "second-readback", "declining-clock", "expired"} {
		t.Run(stage, func(t *testing.T) {
			c := trialTest(t.TempDir())
			req := testRequest(t, c)
			checkRehearsal(t, c, req, "prepared")
			fail := func(coordJournal) error { return errors.New("unavailable") }
			switch stage {
			case "occupied":
				c.trial.available = func(string) error { return errCoordBusy }
			case "start":
				c.trial.arm = fail
			case "readback":
				c.trial.ready = fail
			case "second-readback":
				count := 0
				c.trial.ready = func(coordJournal) error {
					count++
					if count == 2 {
						return errCoordBusy
					}
					return nil
				}
			default:
				c.trial.arm = func(j coordJournal) error {
					now := j.Window.DeadlineUS
					if stage == "declining-clock" {
						now = j.Window.StartUS - 1
					}
					c.trial.now = func() (string, int64, error) { return initialBoot, now, nil }
					return nil
				}
			}
			if _, err := c.run(t.Context(), trialOp("arm", req)); !errors.Is(err, errCoordRecovery) {
				t.Fatal(err)
			}
			expectTrialValue(t, c, false)
			result := "rolled-back"
			if stage == "occupied" {
				result = "cancelled"
			}
			checkRehearsal(t, c, trialOp("cancel", req), result)
			expectTrialValue(t, c, false)
		})
	}
}

func TestCoordinatorDeadline(t *testing.T) {
	for _, condition := range []string{"confirm", "cancel", "deadline", "reboot", "unavailable", "damaged", "cannot-restore", "timer-lost"} {
		t.Run(condition, func(t *testing.T) {
			c := trialTest(t.TempDir())
			req := testRequest(t, c)
			checkRehearsal(t, c, req, "prepared")
			armed := checkRehearsal(t, c, trialOp("arm", req), "waiting")
			expectTrialValue(t, c, true)
			again := checkRehearsal(t, c, trialOp("arm", req), "waiting")
			if armed.DeadlineUS != again.DeadlineUS {
				t.Fatal("deadline extended")
			}
			checkRehearsal(t, c, trialOp("recover", req), "waiting")
			op, result := "confirm", "rolled-back"
			switch condition {
			case "confirm":
				result = "confirmed"
			case "cancel":
				op = "cancel"
			case "deadline":
				c.trial.now = func() (string, int64, error) { return initialBoot, armed.DeadlineUS, nil }
			case "reboot":
				c.trial.now = func() (string, int64, error) { return "22222222-2222-2222-2222-222222222222", 1, nil }
				op = "recover"
			case "unavailable":
				c.trial.now = func() (string, int64, error) { return "", 0, errCoordRecovery }
			case "timer-lost":
				c.trial.ready = func(coordJournal) error { return errCoordRecovery }
			case "damaged", "cannot-restore":
				name := filepath.Join(c.work(), "devices")
				if condition == "cannot-restore" {
					name = filepath.Join(c.dir, "value")
				}
				data, err := os.ReadFile(name)
				if err != nil || os.WriteFile(name, []byte("damaged"), 0600) != nil {
					t.Fatal("fixture")
				}
				if _, err = c.run(t.Context(), trialOp("cancel", req)); !errors.Is(err, errCoordRecovery) {
					t.Fatal(err)
				}
				if _, err = os.Stat(c.active); err != nil {
					t.Fatal("lost hold")
				}
				if err = os.WriteFile(name, data, 0600); err != nil {
					t.Fatal(err)
				}
				op = "cancel"
			}
			checkRehearsal(t, c, trialOp(op, req), result)
			for _, action := range []string{"recover", "status", "confirm", "cancel", "arm"} {
				checkRehearsal(t, c, trialOp(action, req), result)
				expectTrialValue(t, c, result == "confirmed")
			}
			checkRehearsal(t, c, req, result)
		})
	}
}

func TestCoordinatorTrialRace(t *testing.T) {
	c := trialTest(t.TempDir())
	req := testRequest(t, c)
	checkRehearsal(t, c, req, "prepared")
	checkRehearsal(t, c, trialOp("arm", req), "waiting")
	held, resume := make(chan struct{}), make(chan struct{})
	c.checkpoint = func(stage string) error {
		if stage == "confirmed" {
			close(held)
			<-resume
		}
		return nil
	}
	var wg sync.WaitGroup
	var confirmErr error
	wg.Go(func() { _, confirmErr = c.run(t.Context(), trialOp("confirm", req)) })
	<-held
	_, err := c.run(t.Context(), trialOp("recover", req))
	close(resume)
	wg.Wait()
	if !errors.Is(err, errCoordBusy) || confirmErr != nil {
		t.Fatal(err, confirmErr)
	}
	checkRehearsal(t, c, trialOp("recover", req), "confirmed")
	expectTrialValue(t, c, true)
}

func TestCoordinatorTrialExit(t *testing.T) {
	if stop := os.Getenv("B5_TEST_TRIAL_EXIT"); stop != "" {
		c := trialTest(os.Getenv("B5_TEST_TRIAL_ROOT"))
		req := testRequest(t, c)
		checkRehearsal(t, c, req, "prepared")
		c.checkpoint = func(point string) error {
			if point == stop {
				os.Exit(77)
			}
			return nil
		}
		checkRehearsal(t, c, trialOp("arm", req), "waiting")
		if stop == "confirmed" || stop == "decision" {
			checkRehearsal(t, c, trialOp("confirm", req), "confirmed")
		} else {
			checkRehearsal(t, c, trialOp("cancel", req), "rolled-back")
		}
		t.Fatal("missing stop")
	}
	for _, point := range []string{"arming", "armed", "applying", "changed", "waiting", "reverting", "restored", "rolled-back", "confirmed", "decision"} {
		t.Run(point, func(t *testing.T) {
			c := trialTest(t.TempDir())
			req := testRequest(t, c)
			bin, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestCoordinatorTrialExit$")
			cmd.Env = append(os.Environ(), "B5_TEST_TRIAL_ROOT="+c.state, "B5_TEST_TRIAL_EXIT="+point)
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 77 {
				t.Fatalf("%v %s", err, output)
			}
			c.trial.now = func() (string, int64, error) { return initialBoot, trialDurationUS + 2000, nil }
			want := "rolled-back"
			if point == "confirmed" || point == "decision" {
				want = "confirmed"
			}
			for range 2 {
				checkRehearsal(t, c, trialOp("recover", req), want)
				expectTrialValue(t, c, want == "confirmed")
			}
			checkRehearsal(t, c, coordRequest{action: "inspect"}, "idle")
		})
	}
}
