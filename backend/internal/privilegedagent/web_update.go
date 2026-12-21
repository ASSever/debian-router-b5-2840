package privilegedagent

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"time"
)

//go:embed web_update.py
var updateScript []byte

type UpdateChange struct {
	Action   string `json:"action"`
	Revision string `json:"revision"`
}

type UpdateStatus struct {
	Current   string `json:"current"`
	Available string `json:"available,omitempty"`
	Phase     string `json:"phase"`
	Revision  string `json:"revision"`
	Changed   int64  `json:"changed"`
	Commit    string `json:"commit,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Notes     string `json:"notes,omitempty"`
	Error     string `json:"error,omitempty"`
}

var updateRevision = regexp.MustCompile("^[0-9a-f]{32}$")

func (c UpdateChange) Valid() bool {
	return (c.Action == "check" || c.Action == "install") && updateRevision.MatchString(c.Revision)
}

func updateCommand(ctx context.Context, action, revision string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-", action, revision)
	cmd.Stdin = bytes.NewReader(updateScript)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	return cmd
}

// RunUpdateWorker is only invoked by a detached systemd unit.
func RunUpdateWorker(revision string) error {
	if os.Geteuid() != 0 || !updateRevision.MatchString(revision) {
		return os.ErrInvalid
	}
	cmd := updateCommand(context.Background(), "worker", revision)
	cmd.Stdout = os.Stdout
	if cmd.Run() != nil {
		return errors.New("update worker unavailable")
	}
	return nil
}

func updateRequest(req Request) Response {
	action, revision := "status", ""
	if req != (Request{Operation: "update-status"}) {
		if req.Update == nil || !req.Update.Valid() || req != (Request{Operation: "update-request", Update: req.Update}) {
			return Response{Error: "invalid_update"}
		}
		action, revision = req.Update.Action, req.Update.Revision
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	output, err := updateCommand(ctx, action, revision).Output()
	var status UpdateStatus
	if err != nil || len(output) > 8192 || json.Unmarshal(output, &status) != nil {
		return Response{Error: "update_unavailable"}
	}
	if status.Error != "" {
		return Response{Error: status.Error}
	}
	return Response{Update: &status}
}
