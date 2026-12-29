package network

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

const recoveryDir = "/var/lib/debian-router-agent"
const historyFile = recoveryDir + "/path-history.json"
const controlSocket = recoveryDir + "/path-control.sock"

func strictJSON(input io.Reader, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(input, 8193))
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err != nil || len(raw) > 8192 || decoder.Decode(dst) != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid_recovery_request")
	}
	return nil
}

func readHistory() (pathpolicy.Coordinator, error) {
	var s pathpolicy.Coordinator
	data, err := os.ReadFile(historyFile)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil || len(data) > 32768 || json.Unmarshal(data, &s) != nil || len(s.History) > 32 || s.Policy.Validate() != nil {
		return s, errors.New("invalid_path_history")
	}
	return s, nil
}

func saveHistory(s pathpolicy.Coordinator) error {
	f, err := os.CreateTemp(recoveryDir, ".path-history-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if json.NewEncoder(f).Encode(s) != nil || f.Sync() != nil {
		f.Close()
		return errors.New("path_history_write")
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), historyFile); err != nil {
		return err
	}
	dir, err := os.Open(recoveryDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

type revisionEdit struct {
	Revision string              `json:"revision"`
	Policy   pathpolicy.Recovery `json:"policy"`
}
type editRequest struct {
	edit  revisionEdit
	reply chan string
}

func recoveryCLI(args []string, input io.Reader) error {
	out := json.NewEncoder(os.Stdout)
	switch {
	case args[0] == "history" && len(args) == 1:
		s, err := readHistory()
		if err != nil {
			return err
		}
		return out.Encode(s)
	case args[0] == "simulate" && len(args) == 2 && args[1] == "ids":
		trace, err := pathpolicy.SimulateReserves(input)
		if err != nil {
			return err
		}
		return out.Encode(trace)
	case args[0] == "simulate" && len(args) == 1:
		var v struct {
			Policy  pathpolicy.Recovery `json:"policy"`
			Samples []pathpolicy.Sample `json:"samples"`
		}
		if strictJSON(input, &v) != nil || v.Policy.Validate() != nil || len(v.Samples) < 1 || len(v.Samples) > 64 {
			return errors.New("invalid_simulation")
		}
		var s pathpolicy.Coordinator
		now := time.Unix(0, 0)
		s.Reset(now, "simulation", v.Policy)
		for _, sample := range v.Samples {
			now = now.Add(time.Duration(v.Policy.Interval) * time.Second)
			s.Observe(now, "simulation", sample)
		}
		return out.Encode(s)
	case args[0] == "revise" && len(args) == 2:
		var edit revisionEdit
		edit.Revision = args[1]
		if len(edit.Revision) != 64 || strictJSON(input, &edit.Policy) != nil || edit.Policy.Validate() != nil {
			return errors.New("invalid_edit")
		}
		conn, err := net.DialTimeout("unix", controlSocket, time.Second)
		if err != nil {
			return errors.New("no_active_coordinator")
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(8 * time.Second))
		if json.NewEncoder(conn).Encode(edit) != nil || conn.(*net.UnixConn).CloseWrite() != nil {
			return errors.New("edit_failed")
		}
		var revision string
		if json.NewDecoder(conn).Decode(&revision) != nil || len(revision) != 64 {
			return errors.New("revision_conflict_or_busy")
		}
		return out.Encode(revision)
	}
	return errors.New("invalid_recovery_command")
}

// The parent directory is root-only. The lease serializes requests, never
// placing an unbounded queue of client sockets or probes in memory.
func serveEdits(ctx context.Context, listener *net.UnixListener, requests chan<- editRequest) {
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(6 * time.Second))
			var v revisionEdit
			if strictJSON(conn, &v) != nil || v.Policy.Validate() != nil {
				return
			}
			r := editRequest{v, make(chan string, 1)}
			select {
			case requests <- r:
			default:
				return
			}
			select {
			case <-ctx.Done():
			case reply := <-r.reply:
				_ = json.NewEncoder(conn).Encode(reply)
			}
		}()
	}
}

// Hold the same lock as profile promotion while checking generation and
// committing the result. Unavailable or superseded profiles force a block.
func (p tunPlan) withProfile(commit func() error) error {
	f, err := os.Open(filepath.Join(proxy.ProfileStatePath, ".lock"))
	if err != nil {
		return err
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil {
		return errors.New("profile_busy")
	}
	generation, err := os.Readlink(filepath.Join(proxy.ProfileStatePath, "active"))
	if err != nil || generation != p.Generation {
		return errors.New("profile_superseded")
	}
	return commit()
}

func (p tunPlan) coordinate(parent context.Context, pid int) (result error) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(p.Policy.Seconds)*time.Second)
	defer cancel()
	state, err := readHistory()
	if err != nil {
		return err
	}
	// Unlink only a stale socket while holding the exclusive lease lock.
	if st, e := os.Lstat(controlSocket); e == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return errors.New("invalid_control_socket")
		}
		if e = os.Remove(controlSocket); e != nil {
			return e
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: controlSocket, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	requests := make(chan editRequest, 1)
	go serveEdits(ctx, listener, requests)
	state.Reset(time.Now(), p.Revision, *p.Policy.Recovery)
	if err = assignFlows(pathpolicy.Block); err != nil {
		return err
	}
	if err = saveHistory(state); err != nil {
		return err
	}
	fmt.Println("active", p.Revision, pid)
	type round struct {
		revision string
		sample   pathpolicy.Sample
	}
	results := make(chan round, 1)
	var probes sync.WaitGroup
	// Once active, persistence and profile errors must not return the client
	// to ordinary forwarding. Retain the block until explicit stop or expiry.
	defer func() {
		if result != nil {
			_ = listener.Close()
			blockErr := assignFlows(pathpolicy.Block)
			state.Reset(time.Now(), state.Revision, state.Policy)
			state.History[len(state.History)-1].Reason = "profile_or_commit_failed"
			result = errors.Join(result, blockErr, saveHistory(state))
			<-ctx.Done()
		}
		cancel()
		probes.Wait()
	}()
	tick := time.NewTimer(0)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			probes.Add(1)
			go func(rev string, c pathpolicy.Recovery) { defer probes.Done(); results <- round{rev, p.sample(ctx, c)} }(state.Revision, state.Policy)
		case r := <-requests:
			if r.edit.Revision != state.Revision {
				r.reply <- ""
				continue
			}
			if !reflect.DeepEqual(state.Policy, r.edit.Policy) {
				raw, _ := json.Marshal(r.edit)
				revision := fmt.Sprintf("%x", sha256.Sum256(raw))
				if err = assignFlows(pathpolicy.Block); err != nil {
					return err
				}
				state.Reset(time.Now(), revision, r.edit.Policy)
				if err = saveHistory(state); err != nil {
					return err
				}
			}
			r.reply <- state.Revision
		case result := <-results:
			if result.revision != state.Revision {
				tick.Reset(0)
				continue
			}
			previous, last := state.Selected, state.Last
			err = p.withProfile(func() error {
				state.Observe(time.Now(), result.revision, result.sample)
				if state.Selected != previous {
					return assignFlows(state.Selected)
				}
				return nil
			})
			if err != nil {
				return err
			}
			if state.Selected != previous || !reflect.DeepEqual(last, state.Last) {
				if err = saveHistory(state); err != nil {
					return err
				}
			}
			tick.Reset(time.Duration(state.Policy.Interval) * time.Second)
		}
	}
}

// RecordedTransitions returns committed coordinator decisions without profile configuration.
func RecordedTransitions() ([]pathpolicy.Event, error) {
	state, err := readHistory()
	return state.History, err
}
