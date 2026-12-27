package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

var backupProgram = flag.String("backup-program", "", "installed router-api inside private lab")
var backupHour = flag.Bool("backup-hour", false, "wait for one real interval")
var backupFaults = flag.Bool("backup-faults-vm", false, "private VM only: storage faults and missed run")

const labOrigin = "https://" + listenAddress

// This socket only supplies synthetic agent-owned files. The API, its
// scheduler, SQLite image, TLS and encryption are the installed executable.
func scheduleAgent(t *testing.T, socket string) {
	_, pair := inputPair(t)
	files := slices.DeleteFunc(snapshotFixture(pair[:2:2]), func(f agent.BackupConfig) bool {
		return f.Name == "reference/tls.json" || f.Name == "reference/schedule.json"
	})
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			var req agent.Request
			resp := agent.Response{Status: "error"}
			if json.NewDecoder(conn).Decode(&req) == nil {
				switch req.Operation {
				case "backup-configs":
					resp = agent.Response{Status: "ok", BackupConfigs: &files}
				case "restore-finalize", "restore-rollback":
					resp = agent.Response{Status: "ok"}
				}
			}
			_ = json.NewEncoder(conn).Encode(resp)
			conn.Close()
		}
	}()
}

func labBackupHTTP(t *testing.T, client *http.Client, path string, body any, code int) []byte {
	t.Helper()
	var b bytes.Buffer
	method := "GET"
	if body != nil {
		method = "POST"
		if json.NewEncoder(&b).Encode(body) != nil {
			t.Fatal("encoding fixture")
		}
	}
	req, err := http.NewRequestWithContext(t.Context(), method, labOrigin+path, &b)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", labOrigin)
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxSealedBytes+1))
	if err != nil || res.StatusCode != code {
		t.Fatalf("%s status %d", path, res.StatusCode)
	}
	if path == encryptedRoute && (res.Header.Get("X-Backup-SHA256") != fingerprint(data) || res.Header.Get("X-Backup-Format") != "5") {
		t.Fatal("download integrity")
	}
	return data
}

func labEvidence(t *testing.T, root string) map[string]string {
	result := inputEvidence(t, root)
	for name := range result {
		st, err := os.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		x := st.Sys().(*syscall.Stat_t)
		if x.Uid != 0 || x.Gid != uint32(os.Getegid()) {
			t.Fatal("owner changed")
		}
		if st.Mode().IsRegular() && !ownedArchive(st) && st.Mode() != 0644 {
			t.Fatal("unsafe mode", filepath.Base(name))
		}
	}
	return result
}

func waitForSchedule(t *testing.T, root string, count int, timeout time.Duration) scheduleState {
	t.Helper()
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		s, files, err := inspectSchedule(root)
		if err == nil && s.Count == count {
			describeScheduled(root, &s, files)
			if len(s.Items) == count && s.Items[0].Report != nil {
				var h backupHistory
				if optionalRecord(root, recordsFile, &h) == nil && h.Scheduled.Success != nil && h.Scheduled.Success.At >= s.Items[0].At-1 {
					return s
				}
			}
		}
		delay := 100 * time.Millisecond
		if time.Until(end) > 150*time.Second {
			delay = 20 * time.Second
		}
		time.Sleep(delay)
	}
	var h backupHistory
	_ = optionalRecord(root, recordsFile, &h)
	if h.Scheduled.Failure != nil {
		t.Fatal("schedule failed", h.Scheduled.Failure.Problem)
	}
	t.Fatal("missing scheduled receipt")
	return scheduleState{}
}

func TestSnapshotScheduleInstalled(t *testing.T) {
	if *backupProgram == "" {
		t.Skip("requires isolated production binary")
	}
	if !filepath.IsAbs(*backupProgram) || os.Geteuid() != 0 || *backupHour && *backupFaults {
		t.Fatal("invalid lab")
	}
	for _, path := range []string{"/var/lib", "/tmp", "/run"} {
		var fs syscall.Statfs_t
		if syscall.Statfs(path, &fs) != nil || fs.Type != 0x1021994 || fs.Blocks*uint64(fs.Bsize) > 64<<20 {
			t.Fatal("private tmpfs required")
		}
		if names, err := os.ReadDir(path); err != nil || len(names) != 0 && !(path == "/run" && len(names) == 1 && names[0].Name() == "systemd") {
			t.Fatal("empty namespace required", path)
		}
	}
	if ifaces, err := net.Interfaces(); err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" {
		t.Fatal("private network required")
	}
	root := "/var/lib/sample"
	if os.Mkdir(root, 0700) != nil {
		t.Fatal("state")
	}
	t.Setenv("STATE_DIRECTORY", root)
	socket := "/run/fixture.sock"
	scheduleAgent(t, socket)
	id, cfg := scheduleFixture(t, root)
	db, err := database.Open(filepath.Join(root, "router.db"))
	if err != nil {
		t.Fatal(err)
	}
	pass := rand.Text()
	var initial string
	created, err := admin.Initialize(t.Context(), db, func(secret string) error { initial = secret; return nil })
	if err != nil || !created || admin.ChangePassword(t.Context(), db, initial, pass) != nil || db.Close() != nil {
		t.Fatal("setup failed")
	}
	cert, _, _, err := loadTLSCertificate(root)
	if err != nil {
		t.Fatal(err)
	}
	ca := x509.NewCertPool()
	pem, err := os.ReadFile(cert)
	if err != nil || !ca.AppendCertsFromPEM(pem) {
		t.Fatal("trust")
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 20 * time.Second, Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS12}}}
	defer client.CloseIdleConnections()
	env := []string{"STATE_DIRECTORY=" + root, "ROUTER_AGENT_SOCKET=" + socket, "PATH=/usr/bin:/bin"}
	var child *exec.Cmd
	start := func() {
		child = exec.CommandContext(t.Context(), *backupProgram)
		child.Env = env
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		for range 100 {
			conn, err := net.DialTimeout("tcp", listenAddress, time.Second)
			if err == nil {
				conn.Close()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("server unavailable")
	}
	stop := func() {
		if child != nil {
			proc := child
			child = nil
			if proc.Process.Signal(syscall.SIGTERM) != nil || proc.Wait() != nil {
				t.Error("server shutdown")
			}
		}
	}
	defer stop()
	start()
	first := waitForSchedule(t, root, 1, 10*time.Second)
	item := first.Items[0]
	if item.Report.Decrypted || item.Report.Version != 5 || !item.Report.Integrity || item.Recipient != fingerprint([]byte(cfg.Recipient)) {
		t.Fatal("recipient proof before verification")
	}
	request := func(path string, data any, code int) []byte { return labBackupHTTP(t, client, path, data, code) }
	request("/api/backup/estimate", nil, 401)
	request("/api/auth/login", map[string]string{"password": pass}, 200)
	evidence := labEvidence(t, root)
	var estimate backupEstimate
	for range 2 {
		if json.Unmarshal(request("/api/backup/estimate", nil, 200), &estimate) != nil || estimate.ScheduleRevision != cfg.Revision || estimate.Free == nil || *estimate.Free > 16<<20 || estimate.EncryptedBytes < item.Bytes || !slices.Equal(estimate.Report.Included, item.Report.Included) {
			t.Fatal("estimate")
		}
		request(scheduleRoute, nil, 200)
	}
	if !reflect.DeepEqual(evidence, labEvidence(t, root)) {
		t.Fatal("GET mutated storage")
	}
	key := rand.Text()
	request("/api/auth/archive-permit", map[string]string{"password": pass, "action": "backup"}, 204)
	manual := request(encryptedRoute, map[string]string{"passphrase": key}, 200)
	decode := func(data []byte, key string) restoreArchive {
		raw, err := openArchive(data, key)
		if err != nil {
			t.Fatal("receiver failed")
		}
		defer clear(raw)
		a, err := parseRestoreArchive(t.Context(), raw, "")
		if err != nil {
			t.Fatal("manifest failed")
		}
		return a
	}
	byHand := decode(manual, key)
	read := func(name string) restoreArchive {
		data, err := readScheduled(root, name)
		if err != nil {
			t.Fatal(err)
		}
		return decode(data, id.String())
	}
	check := func(name string) {
		s := read(name)
		if len(s.format.Coverage) != 36 || !reflect.DeepEqual(byHand.format.Coverage, s.format.Coverage) || s.format.Revision != byHand.format.Revision {
			t.Fatal("manual and scheduled snapshots diverged")
		}
	}
	check(item.Name)
	creds := t.TempDir()
	authorize := func(key string) bool {
		for name, value := range map[string]string{"archive.admin": pass, "archive.identity": key} {
			path := filepath.Join(creds, name)
			if err := os.WriteFile(path, []byte(value), 0400); err != nil {
				t.Fatal("temporary credential")
			}
		}
		cmd := exec.CommandContext(t.Context(), *backupProgram, "snapshot-protect", item.Name, "--confirm")
		cmd.Env = append(slices.Clone(env), "CREDENTIALS_DIRECTORY="+creds)
		ok := cmd.Run() == nil
		for _, name := range []string{"archive.admin", "archive.identity"} {
			if os.Remove(filepath.Join(creds, name)) != nil {
				t.Fatal("credential cleanup")
			}
		}
		return ok
	}
	if authorize(rand.Text()) || !authorize(id.String()) {
		t.Fatal("pin verification")
	}
	var current scheduleState
	if json.Unmarshal(request(scheduleRoute, nil, 200), &current) != nil || current.Protected != item.Name || current.HistoryUnavailable || !current.Items[0].Report.Decrypted || current.History.Manual.Success == nil || !current.History.Manual.Success.Report.Decrypted || current.History.Scheduled.Success.Report.Decrypted || current.Restored != 0 {
		t.Fatal("distinct evidence")
	}
	t.Logf("PASS manual=%d scheduled=%d estimate=%d V5 classes=36 same revision GET unchanged public-only=false recipient=true protected=true", len(manual), item.Bytes, estimate.EncryptedBytes)
	if *backupHour {
		second := waitForSchedule(t, root, 2, 63*time.Minute)
		next := second.Items[0]
		if next.Name == item.Name || next.At-item.At < 3600 || next.Report.Decrypted || second.Protected != item.Name {
			t.Fatal("interval or proof")
		}
		evidence = labEvidence(t, root)
		check(item.Name)
		check(next.Name)
		if !reflect.DeepEqual(evidence, labEvidence(t, root)) {
			t.Fatal("recipient read changed data")
		}
		t.Logf("PASS actual interval=%ds archives=%d bytes=%d both readable, original protected, no writes", next.At-item.At, second.Count, second.Bytes)
	}
	if *backupFaults {
		stop()
		path := filepath.Join(root, scheduleFolder, item.Name)
		past := time.Now().Add(-2 * time.Hour)
		if os.Chtimes(path, past, past) != nil {
			t.Fatal("missed run")
		}
		start()
		second := waitForSchedule(t, root, 2, 10*time.Second)
		stop()
		start()
		time.Sleep(time.Second)
		stop()
		s, files, err := inspectSchedule(root)
		if err != nil || s.Count != 2 || second.Protected != item.Name {
			t.Fatal("missed run duplicate")
		}
		check(second.Items[0].Name)
		scheduleStorageFaults(t, root, s, files, item.Name)
		check(item.Name)
		t.Log("PASS missed interval, restart, ENOSPC, rotation fault, protected recipient read")
	}
	stop()
}

// Called only in the throw-away VM with private noswap tmpfs and no live state.
func scheduleStorageFaults(t *testing.T, root string, s scheduleState, files []scheduledFile, pinned string) {
	t.Helper()
	var victim scheduledFile
	for _, f := range files {
		if filepath.Base(f.path) != pinned {
			victim = f
		}
	}
	if victim.info == nil {
		t.Fatal("no rotation candidate")
	}
	receipt := victim.path + ".report"
	if os.Rename(receipt, receipt+".good") != nil || os.Mkdir(receipt, 0700) != nil {
		t.Fatal("fault injection")
	}
	if !errors.Is(retireScheduled(filepath.Dir(receipt), []scheduledFile{victim}), errRotation) {
		t.Fatal("rotation accepted unsafe receipt")
	}
	if os.Remove(receipt) != nil || os.Rename(receipt+".good", receipt) != nil {
		t.Fatal("remove fault")
	}
	before := inputEvidence(t, filepath.Dir(receipt))
	filler, err := os.CreateTemp(root, "pressure")
	if err != nil {
		t.Fatal(err)
	}
	free := backupAvailable(root)
	if free == nil || *free < 65536 || *free > 16<<20 || syscall.Fallocate(int(filler.Fd()), 0, 0, int64(*free)-4096) != nil {
		t.Fatal("private quota")
	}
	err = publishScheduled(root, s, files, time.Now(), make([]byte, 128<<10), backupReport{}, rand.Text())
	if filler.Close() != nil || os.Remove(filler.Name()) != nil || !errors.Is(err, syscall.ENOSPC) {
		t.Fatal("missing ENOSPC", err)
	}
	after := inputEvidence(t, filepath.Dir(receipt))
	delete(before, filepath.Dir(receipt))
	delete(after, filepath.Dir(receipt))
	if !reflect.DeepEqual(before, after) {
		t.Fatal("incomplete file offered")
	}
}
