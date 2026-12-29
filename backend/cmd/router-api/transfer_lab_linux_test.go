package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"filippo.io/age"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var transferProgram = flag.String("transfer-program", "", "absolute path, requires empty private tmpfs mounts")
var sourceVM = flag.Bool("transfer-source-vm", false, "also use the agent in a synthetic VM")

// This test is intentionally unavailable to normal installations. A transient
// service supplies a new /var/lib and /tmp; no existing state may be opened.
func TestSnapshotTransferInstalled(t *testing.T) {
	if *transferProgram == "" {
		t.Skip("requires isolated mount namespace")
	}
	if os.Geteuid() != 0 || !filepath.IsAbs(*transferProgram) {
		t.Fatal("requires sandbox")
	}
	for _, dir := range []string{"/var/lib", "/tmp"} {
		var fs syscall.Statfs_t
		if syscall.Statfs(dir, &fs) != nil || fs.Type != 0x01021994 {
			t.Fatal("expected tmpfs")
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatal("expected empty private mount", dir)
		}
	}
	if *sourceVM {
		machine, err := exec.Command("/usr/bin/systemd-detect-virt").Output()
		if err != nil || string(machine) != "kvm\n" {
			t.Fatal("only use synthetic KVM source")
		}
	}
	if os.MkdirAll(transferState, 0700) != nil || os.Mkdir(transferDir, 0700) != nil {
		t.Fatal("create fixtures")
	}
	cred := t.TempDir()
	set := func(name, value string) {
		path := filepath.Join(cred, "transfer."+name)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal("fixture update")
		}
		if os.WriteFile(path, []byte(value), 0400) != nil {
			t.Fatal("credential")
		}
	}
	dbPath := transferState + "/router.db"
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatal("fixture DB")
	}
	raw := ""
	created, err := admin.Initialize(t.Context(), db, func(p string) error { raw = p; return nil })
	password := rand.Text()
	if !created || err != nil || admin.ChangePassword(t.Context(), db, raw, password) != nil {
		t.Fatal("fixture login")
	}
	id, _ := age.GenerateX25519Identity()
	other, _ := age.GenerateX25519Identity()
	files, material := transferFixture(t)
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	material.WireGuard.ClientConfig += "\nPresharedKey = " + psk.String()
	a := transferSample(t, db, id, files, material)
	next, material2 := transferFixture(t)
	b := transferSample(t, db, id, next, material2)
	if db.Close() != nil || os.Chmod(dbPath, 0600) != nil {
		t.Fatal("fixture close")
	}
	stat := func(dir string) string {
		var result strings.Builder
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal("inventory")
		}
		for _, entry := range entries {
			st, err := entry.Info()
			if err != nil || !privateFile(st, 0) {
				t.Fatal("wrong owner or mode")
			}
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Fatal("read")
			}
			if dir == transferDir && entry.Name() != decisionFile && entry.Name() != fingerprint(data)+".age" {
				t.Fatal("clear or temporary data")
			}
			fmt.Fprint(&result, entry.Name(), st.ModTime(), st.Mode(), fingerprint(data))
		}
		return result.String()
	}
	call := func(args string, data []byte, success bool) string {
		t.Helper()
		cmd := exec.Command(*transferProgram, append([]string{"transfer"}, strings.Fields(args)...)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "STATE_DIRECTORY=" + transferState, "CREDENTIALS_DIRECTORY=" + cred}
		cmd.Stdin = bytes.NewReader(data)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if (err == nil) != success || !success && (!strings.Contains(stderr.String(), "not authorized") || stdout.Len() != 0) {
			t.Fatal("unexpected CLI result", args)
		}
		if success && stderr.Len() != 0 {
			t.Fatal("unexpected diagnostic")
		}
		return strings.TrimSpace(stdout.String())
	}
	set("admin", password)
	if *sourceVM {
		sub := transferState + "/proxy-subscription.json"
		if os.WriteFile(sub, testJSON(t, material.Catalog), 0600) != nil {
			t.Fatal("synthetic feed")
		}
		pub := id.Recipient().String()
		set("recipient", pub)
		set("pin", fingerprint([]byte("other")))
		call("export --confirm", nil, false)
		if stat(transferDir) != "" {
			t.Fatal("export without pin")
		}
		set("pin", fingerprint([]byte(pub)))
		digest := call("export --confirm", nil, true)
		if !validDigest(digest) {
			t.Fatal("digest")
		}
		body, err := os.ReadFile(filepath.Join(transferDir, digest+".age"))
		if err != nil || fingerprint(body) != digest {
			t.Fatal("unreadable export")
		}
		o, err := openTransfer(t.Context(), body, id, digest)
		if err != nil || o.Catalog == nil || o.Catalog.Feeds["first"] != material.Catalog.Feeds["first"] {
			t.Fatal("agent export round trip")
		}
		t.Log("pinned export, installed agent, private subscription recovered")
	}
	before := stat(transferState)
	initial := stat(transferDir)
	set("sha256", fingerprint(a))
	set("identity", other.String())
	call("receive --confirm", a, false)
	set("identity", id.String())
	call("receive", a, false)
	set("admin", raw)
	call("receive --confirm", a, false)
	set("admin", password)
	call("receive --confirm", b, false)
	const summary = "pppoe=true subscription=true ddns=2 mqtt=true wg_server=true wg_client=true active=false"
	if call("check --confirm", a, true) != summary || stat(transferDir) != initial {
		t.Fatal("check or refusal wrote data")
	}
	if call("receive --confirm", a, true) != summary {
		t.Fatal("receive")
	}
	stable := stat(transferDir)
	if call("verify --confirm", nil, true) != summary || stat(transferDir) != stable {
		t.Fatal("verify wrote data")
	}
	set("sha256", fingerprint(b))
	if *sourceVM {
		// Fill only the bounded scratch tmpfs supplied for this test.
		var fs syscall.Statfs_t
		if syscall.Statfs(transferDir, &fs) != nil || fs.Type != 0x01021994 || fs.Blocks*uint64(fs.Bsize) > 100<<20 {
			t.Fatal("unbounded mount")
		}
		full := "/var/lib/test-reservation"
		f, err := os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil || syscall.Fallocate(int(f.Fd()), 0, 0, int64(fs.Bavail)*fs.Bsize) != nil || f.Close() != nil {
			t.Fatal("tmpfs reservation")
		}
		call("receive --confirm", b, false)
		if os.Remove(full) != nil || stat(transferDir) != stable {
			t.Fatal("changed on ENOSPC")
		}
		t.Log("full private tmpfs, no partial selection")
	}
	call("receive --confirm", b, true)
	set("sha256", fingerprint(a))
	call("rollback --confirm", nil, true)
	v, err := openStore(transferDir)
	if err != nil {
		t.Fatal("reopen")
	}
	owners, err := v.admit(t.Context(), "verify", nil, id, fingerprint(a))
	v.close()
	if err != nil {
		t.Fatal("verification")
	}
	checkOwners(t, owners, material)
	set("sha256", fingerprint(b))
	call("revoke --confirm", nil, true)
	call("receive --confirm", b, false)
	set("sha256", fingerprint(a))
	call("verify --confirm", nil, true)
	if stat(transferState) != before {
		t.Fatal("changed service state")
	}
	if stat(transferDir) == "" {
		t.Fatal("missing encrypted store")
	}
	t.Log("6 classes restored offline, 5 refusals, read-only check and verify, rollback, revocation, stable source")
}
