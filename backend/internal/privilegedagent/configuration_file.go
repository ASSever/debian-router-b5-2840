package privilegedagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Only the API sees the session, password, comparison tag and readback
// proof. This message never carries a filesystem path or a command.
type FileCommand struct {
	Action     string          `json:"action"`
	ID         string          `json:"id,omitempty"`
	Key        string          `json:"key,omitempty"`
	Base       string          `json:"base,omitempty"`
	Document   json.RawMessage `json:"document,omitempty"`
	Expires    int64           `json:"expires,omitempty"`
	Gateway    string          `json:"gateway,omitempty"`
	Connection string          `json:"connection,omitempty"`
}

type FileStatus struct {
	Stage    string     `json:"stage"`
	ID       string     `json:"id,omitempty"`
	Classes  []string   `json:"classes,omitempty"`
	Reason   string     `json:"reason,omitempty"`
	Gateway  string     `json:"gateway,omitempty"`
	Previous string     `json:"previous_gateway,omitempty"`
	Revision string     `json:"revision,omitempty"`
	Now      time.Time  `json:"server_time"`
	Deadline *time.Time `json:"deadline,omitempty"`
	Verified bool       `json:"verified"`
}

var fileDigest = regexp.MustCompile("^[0-9a-f]{64}$")

func (q FileCommand) Valid() bool {
	if q.ID != "" && !ValidRestoreID(q.ID) {
		return false
	}
	if q.Action == "apply" || q.Action == "preview" {
		if q.ID != "" || !fileDigest.MatchString(q.Base) || q.Gateway != "" || q.Expires <= 0 || len(q.Document) == 0 || len(q.Document) > 2<<20 {
			return false
		}
		if q.Action == "preview" {
			return q.Key == "" && q.Connection == ""
		}
		return fileDigest.MatchString(q.Key) && fileDigest.MatchString(q.Connection)
	}
	if len(q.Document) != 0 || q.Base != "" || q.Expires != 0 {
		return false
	}
	if q.Action == "confirm" {
		ip, e := netip.ParseAddr(q.Gateway)
		return q.ID != "" && q.Key == "" && fileDigest.MatchString(q.Connection) && e == nil && ip.Is4() && !ip.IsLoopback()
	}
	if q.Gateway != "" || q.Connection != "" {
		return false
	}
	switch q.Action {
	case "lookup":
		return fileDigest.MatchString(q.Key) && q.ID == ""
	case "status":
		return q.Key == ""
	case "cancel":
		return q.Key == "" && q.ID != ""
	}
	return false
}

func SendFile(ctx context.Context, socket string, q FileCommand) (Response, error) {
	return sendRequest(ctx, socket, Request{Operation: "configuration-file", File: &q})
}

// Admission is bounded before launching a separate worker. The existing
// on-disk coordinator remains authoritative if the peer disconnects.
var fileSlot = make(chan struct{}, 1)

func runFileCommand(q FileCommand) Response {
	select {
	case fileSlot <- struct{}{}:
		defer func() { <-fileSlot }()
	default:
		return Response{Error: "configuration_busy"}
	}
	unavailable := Response{Error: "operation_unknown"}
	data, err := json.Marshal(q)
	if err != nil || !q.Valid() {
		return Response{Error: "invalid_request"}
	}
	ctx, done := context.WithTimeout(context.Background(), 48*time.Second)
	defer done()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--pipe", "--collect", "--wait",
		"-p", "RuntimeMaxSec=100s", "-p", "UMask=0077", "-p", "LimitCORE=0",
		"-p", "SupplementaryGroups=debian-router-agent", "-p", "NoNewPrivileges=yes",
		"-p", "PrivateTmp=yes", "-p", "PrivateDevices=yes", "-p", "ProtectHome=yes", "-p", "ProtectSystem=strict",
		"-p", "ProtectKernelTunables=yes", "-p", "ProtectKernelModules=yes", "-p", "ProtectControlGroups=yes",
		"-p", "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
		"-p", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER",
		"-p", "ReadWritePaths=/var/lib /etc/systemd/network /etc/systemd/system /run/lock",
		"--setenv=STATE_DIRECTORY=/var/lib/debian-router-b5-2840",
		"--", "/opt/debian-router-b5-2840/current/router-api", "config-rehearsal", "file-worker")
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.Output()
	var reply struct {
		Error  string
		Result *FileStatus
	}
	if err != nil || len(out) > 8192 || json.Unmarshal(out, &reply) != nil {
		return unavailable
	}
	return Response{Error: reply.Error, FileStatus: reply.Result}
}

const FileOperationDir = "/var/lib/debian-router-operations"

// Include the private decision generation in the receipt even after a
// complete compensation. It never appears in the portable file.
func FileEpoch() (string, error) {
	f, err := os.OpenRoot(FileOperationDir)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := ReadBackupFile(f, "decisions", 128<<10)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

// ReadUnconfiguredTarget is exclusively for a read-only readiness report
// before first LAN setup. It must not be used as evidence of a live network.
func ReadUnconfiguredTarget(ctx context.Context) ([]BackupConfig, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	inputs, err := configurationInputs(ctx, filepath.Join(filepath.Dir(exe), "router-agent"))
	if err != nil || ValidateNetworkBackup(inputs) != nil {
		return nil, ErrGenerationChanged
	}
	for _, input := range inputs {
		if strings.HasPrefix(input.Name, "etc/systemd/network/") && input.Name != "etc/systemd/network/10-wan.network" {
			return nil, ErrGenerationChanged
		}
	}
	return inputs, nil
}

// The caller holds all owner locks and runs from the installed API
// beside the snapshot helper. Do not acquire another proxy lock here.
func ReadLockedConfiguration(ctx context.Context) ([]BackupConfig, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return readConfigurationWith(ctx, filepath.Join(filepath.Dir(exe), "router-agent"))
}
