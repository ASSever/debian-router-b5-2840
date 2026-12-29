package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/mqtt"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func testJSON(t *testing.T, item any) []byte {
	t.Helper()
	data, err := json.Marshal(item)
	if err != nil {
		t.Fatal("encode fixture")
	}
	return data
}

func transferFixture(t *testing.T) ([]agent.BackupConfig, ownerMaterial) {
	t.Helper()
	_, net := inputPair(t)
	files := snapshotFixture(net[:2:2])
	var m ownerMaterial
	add := func(name string, data []byte) { files = append(files, agent.BackupConfig{Name: name, Data: data}) }
	add("etc/systemd/network/09-router-wan.network", []byte(`# router-wan-line {"config":{"vlan_id":0,"priority":0,"mtu":1488,"mac":""},"baseline":{"mac":"02:00:00:00:00:05","mtu":1500},"protocol":"pppoe"}
[Match]
Name=enp1s0

[Link]
MACAddress=02:00:00:00:00:05
MTUBytes=1488

[Network]
LinkLocalAddressing=no
IPv6AcceptRA=no
DHCP=no
`))
	m.PPPoE = []byte(fmt.Sprintf(`plugin pppoe.so
nic-enp1s0
ifname ppp0
noauth
noipdefault
defaultroute
defaultroute-metric 1000
usepeerdns
hide-password
persist
maxfail 0
holdoff 5
mtu 1472
user "lab-user"
password "%s"
`, rand.Text()))
	add(pppOptions, m.PPPoE)
	m.Catalog = &proxy.Subscription{
		Report:  proxy.Report{ID: "fresh", Sources: []proxy.Source{{ID: "first", Name: "example", Managed: true}}},
		Servers: []proxy.Server{{Line: 43, Host: "transport.example.test", Port: 443, Protocol: "hysteria2", Credential: rand.Text(), Options: map[string]string{"obfs": "salamander", "obfs-password": rand.Text()}}},
		Feeds:   map[string]string{"first": "https://provider.example.test/" + rand.Text()},
	}
	add(agent.APIBackupSubscription, testJSON(t, m.Catalog))
	rev := strings.Repeat("a", 32)
	p := ddns.Profile{ID: "first", Provider: "dual", Device: "enp1s0", Type: "AAAA", Enabled: true,
		Config: ddns.Config{Endpoint: "https://dns.example.test/nic/update", Interface: "enp1s0", IntervalSeconds: 60, Record: "router.example.test"}}
	off := p
	off.ID = "offline"
	off.Enabled = false
	q := mqtt.Settings{Enabled: true, Config: mqtt.Config{Broker: "mqtts://broker.example.test:8883", ClientID: "lab1", TopicPrefix: "lab/b5", IntervalSeconds: 30}}
	source := map[string][]byte{
		"profiles.json": testJSON(t, struct {
			Revision string
			Profiles []struct {
				ddns.Profile
				Key string
			}
		}{rev, []struct {
			ddns.Profile
			Key string
		}{{p, rev}, {off, strings.Repeat("b", 32)}}}),
		"settings.json": testJSON(t, struct {
			Revision string
			Settings mqtt.Settings
			Key      string
		}{rev, q, rev}),
		"secret-" + rev: testJSON(t, ddns.Secret{Username: rand.Text(), Password: rand.Text()}),
	}
	read := func(name string) ([]byte, error) {
		data, ok := source[name]
		if !ok {
			t.Fatal("unexpected credential read")
		}
		return data, nil
	}
	d, err := ddns.CaptureTransfer(read)
	if err != nil || len(d.Accounts) != 1 {
		t.Fatal("DDNS source selection")
	}
	m.DDNS = &d
	add("reference/ddns.json", testJSON(t, struct {
		Revision string
		Profiles []ddns.Profile
	}{rev, []ddns.Profile{p, off}}))
	source["secret-"+rev] = testJSON(t, mqtt.Secret{Username: rand.Text(), Password: rand.Text()})
	b, err := mqtt.CaptureTransfer(read)
	if err != nil {
		t.Fatal("MQTT selection")
	}
	m.MQTT = &b
	add("reference/mqtt.json", testJSON(t, struct {
		Revision string
		Settings mqtt.Settings
	}{rev, q}))
	q.Enabled = false
	source["settings.json"] = testJSON(t, struct {
		Revision string
		Settings mqtt.Settings
		Key      string
	}{rev, q, rev})
	delete(source, "secret-"+rev)
	if _, err = mqtt.CaptureTransfer(read); err == nil {
		t.Fatal("read disabled MQTT")
	}
	source["profiles.json"] = testJSON(t, struct {
		Revision string
		Profiles []ddns.Profile
	}{rev, []ddns.Profile{}})
	empty, err := ddns.CaptureTransfer(read)
	if err != nil {
		t.Fatal("empty selection")
	}
	if _, err = empty.Recover(source["profiles.json"]); err != nil {
		t.Fatal("empty list replaced by null")
	}
	server, _ := wgtypes.GeneratePrivateKey()
	client, _ := wgtypes.GeneratePrivateKey()
	remote, _ := wgtypes.GeneratePrivateKey()
	m.WireGuard.ServerKey = server.String()
	m.WireGuard.ClientConfig = fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.77.0.2/32, fd77::2/128
DNS = 10.77.0.1
[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.1:51820
PersistentKeepalive = 25`, client, remote.PublicKey())
	addr := netip.MustParseAddr
	profile := vpn.ClientProfile{
		Selected: vpn.Selection{IPv4: addr("192.0.2.100"), IPv6: addr("2001:db8:64:1::100"), MAC: "02:00:00:00:01:02", Mode: "kill"},
		Tunnel4:  addr("10.77.0.2"), Tunnel6: addr("fd77::2"), DNS: addr("10.77.0.1"), Endpoint: netip.MustParseAddrPort("198.51.100.1:51820"), Keepalive: 25, Allowed: "0.0.0.0/0, ::/0"}
	wg := struct {
		Server vpn.Server        `json:"server"`
		Client vpn.ClientProfile `json:"client"`
		SR     string            `json:"server_revision"`
		CR     string            `json:"client_revision"`
		Remote string            `json:"remote_public"`
		Local  string            `json:"client_public"`
		Pub    string            `json:"server_public"`
	}{vpn.Server{Address: netip.MustParsePrefix("10.87.0.1/24"), Endpoint: netip.MustParseAddrPort("203.0.113.1:51820")}, profile, "server", "client", remote.PublicKey().String(), client.PublicKey().String(), server.PublicKey().String()}
	for i := range files {
		if files[i].Name == "reference/wireguard.json" {
			files[i].Data = testJSON(t, wg)
		}
	}
	return files, m
}

func transferSample(t *testing.T, db *sql.DB, id *age.X25519Identity, files []agent.BackupConfig, m ownerMaterial) []byte {
	t.Helper()
	body, err := captureTransfer(t.Context(), db, time.Now(), id.Recipient(), func(context.Context) ([]agent.BackupConfig, ownerMaterial, error) { return files, m, nil })
	if err != nil {
		t.Fatal("capture", err)
	}
	return body
}

func checkOwners(t *testing.T, o recoveredOwners, m ownerMaterial) {
	t.Helper()
	if o.PPPoE == nil || o.PPPoE.Password == "" || !bytes.Contains(m.PPPoE, []byte(o.PPPoE.Password)) || !reflect.DeepEqual(o.Catalog, m.Catalog) ||
		len(o.DDNS) != 2 || o.DDNS[0].Profile.Enabled || o.DDNS[0].Credentials == nil || *o.DDNS[0].Credentials != m.DDNS.Accounts["first"] ||
		o.DDNS[1].Credentials != nil || o.MQTT == nil || o.MQTT.Settings.Enabled || o.MQTT.Credentials == nil || *o.MQTT.Credentials != m.MQTT.Account ||
		o.WireGuard != m.WireGuard {
		t.Fatal("private owner data missing, enabled or changed")
	}
}

func TestSnapshotTransferProbeCredentials(t *testing.T) {
	for _, data := range []string{
		`{"probe_url":"https://test.invalid/?key=abc"}`,
		`{"probe_url":"https://user@test.invalid/","probe_url":"https://test.invalid/"}`,
		`{"group":"proxy","extra":"unrecognized"}`,
	} {
		if validProbeFields("recovery", []byte(data)) {
			t.Fatal("unreviewed probe data")
		}
	}
}

func TestSnapshotTransferProjection(t *testing.T) {
	db, pass := newAdministratorDB(t)
	ctx := t.Context()
	if transferAuthorized(ctx, db, pass) == nil {
		t.Fatal("temporary password accepted")
	}
	newPass := rand.Text()
	if admin.ChangePassword(ctx, db, pass, newPass) != nil || transferAuthorized(ctx, db, pass) == nil || transferAuthorized(ctx, db, newPass) != nil {
		t.Fatal("reauthentication")
	}
	files, m := transferFixture(t)
	var out bytes.Buffer
	if err := captureSnapshot(ctx, db, &out, time.Now(), true, func(context.Context) ([]agent.BackupConfig, error) { return files, nil }); err != nil {
		t.Fatal(err)
	}
	a, err := parseRestoreArchive(ctx, out.Bytes(), "")
	if err != nil || a.format.Version != 5 || len(expectedPrivate(a.resources)) != 6 {
		t.Fatal("reference snapshot", err)
	}
	o, err := m.recover(a.resources)
	if err != nil {
		t.Fatal("owner projection", err)
	}
	checkOwners(t, o, m)
	for _, secret := range []string{newPass, "lab-user", o.PPPoE.Password, m.DDNS.Accounts["first"].Username, m.DDNS.Accounts["first"].Password, m.MQTT.Account.Password, m.MQTT.Account.Username, m.WireGuard.ServerKey, strings.Split(m.WireGuard.ClientConfig, "\n")[1], m.Catalog.Feeds["first"], m.Catalog.Servers[0].Credential, m.Catalog.Servers[0].Options["obfs-password"]} {
		for _, data := range a.resources {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("exposed owner data")
			}
		}
	}
	for _, class := range expectedPrivate(a.resources) {
		incomplete := m
		switch class {
		case "pppoe":
			incomplete.PPPoE = nil
		case "ddns":
			incomplete.DDNS = nil
		case "mqtt":
			incomplete.MQTT = nil
		case "wg-server":
			incomplete.WireGuard.ServerKey = ""
		case "wg-client":
			incomplete.WireGuard.ClientConfig = ""
		case "subscription":
			incomplete.Catalog = nil
		}
		if _, err = incomplete.recover(a.resources); err == nil {
			t.Fatal("missing", class)
		}
	}
	a.resources[pppOptions] = m.PPPoE
	if validatePublicFiles(a.resources, "") == nil {
		t.Fatal("raw member")
	}
	delete(a.resources, pppOptions)
	for _, k := range []string{"ddns", "mqtt"} {
		a.resources[managedDir+k+".json"] = []byte(`{"password":"unexpected"}`)
		if validatePublicFiles(a.resources, "") == nil {
			t.Fatal("untyped manual configuration")
		}
		delete(a.resources, managedDir+k+".json")
	}
	id, _ := age.GenerateX25519Identity()
	pub := id.Recipient().String()
	if _, err = transferRecipient(pub, fingerprint([]byte(pub))); err != nil {
		t.Fatal("valid pin")
	}
	if _, err = transferRecipient(pub, fingerprint([]byte("other"))); err == nil {
		t.Fatal("wrong pin")
	}
	calls := 0
	data, err := captureTransfer(ctx, db, time.Now(), id.Recipient(), func(context.Context) ([]agent.BackupConfig, ownerMaterial, error) {
		calls++
		changed := m
		if calls == 2 {
			changed.MQTT = nil
		}
		return files, changed, nil
	})
	if err == nil || len(data) > 0 {
		t.Fatal("inconsistent read")
	}
}

func testStore(t *testing.T) (*transferStore, string) {
	t.Helper()
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("chmod")
	}
	v, err := openStore(dir)
	if err != nil {
		t.Fatal("open", err)
	}
	t.Cleanup(v.close)
	return v, dir
}

func TestSnapshotTransferStore(t *testing.T) {
	db, _ := newAdministratorDB(t)
	ctx := t.Context()
	id, _ := age.GenerateX25519Identity()
	wrong, _ := age.GenerateX25519Identity()
	files, m := transferFixture(t)
	a := transferSample(t, db, id, files, m)
	again := transferSample(t, db, id, files, m)
	files2, m2 := transferFixture(t)
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	m2.WireGuard.ClientConfig += "\nPresharedKey = " + psk.String()
	b := transferSample(t, db, id, files2, m2)
	if bytes.Contains(b, []byte(psk.String())) {
		t.Fatal("PSK outside protected transfer")
	}
	t.Run("shared revocation", func(t *testing.T) {
		v, _ := testStore(t)
		for _, data := range [][]byte{a, again} {
			if _, err := v.admit(ctx, "receive", data, id, fingerprint(data)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := v.admit(ctx, "revoke", nil, id, fingerprint(a)); err != nil || v.decision.Current != "" || v.decision.Previous != "" {
			t.Fatal("shared revoked value selected")
		}
		if _, err := v.admit(ctx, "rollback", nil, id, fingerprint(again)); err == nil {
			t.Fatal("shared value restored")
		}
	})
	for _, name := range []string{"same", "other"} {
		t.Run(name, func(t *testing.T) {
			v, dir := testStore(t)
			if _, err := openStore(dir); err == nil {
				t.Fatal("unlocked")
			}
			if name == "same" {
				if _, err := v.saveCiphertext(a); err != nil {
					t.Fatal(err)
				}
			}
			stat := func() string {
				var result strings.Builder
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal("directory")
				}
				for _, entry := range entries {
					info, _ := entry.Info()
					raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
					if err != nil || !privateFile(info, uint32(os.Geteuid())) || entry.Name() != decisionFile && !bytes.HasPrefix(raw, []byte("age-encryption.org/v1\n")) {
						t.Fatal("nonprivate or unsealed file")
					}
					fmt.Fprint(&result, entry.Name(), fingerprint(raw), info.ModTime())
				}
				return result.String()
			}
			before := stat()
			for _, test := range []struct {
				key    *age.X25519Identity
				body   []byte
				digest string
			}{{wrong, a, fingerprint(a)}, {id, a, fingerprint(b)}, {id, a[:len(a)-1], fingerprint(a[:len(a)-1])}} {
				if _, err := v.admit(ctx, "receive", test.body, test.key, test.digest); err == nil {
					t.Fatal("unapproved transfer")
				}
			}
			use := func(mode string, body []byte, m ownerMaterial) {
				t.Helper()
				o, err := v.admit(ctx, mode, body, id, fingerprint(body))
				if err != nil {
					t.Fatal(mode, err)
				}
				checkOwners(t, o, m)
			}
			use("check", a, m)
			if stat() != before {
				t.Fatal("check wrote data")
			}
			use("receive", a, m)
			use("receive", b, m2)
			use("rollback", a, m)
			before = stat()
			use("verify", a, m)
			if stat() != before {
				t.Fatal("verify wrote data")
			}
			if _, err := v.admit(ctx, "revoke", nil, id, fingerprint(a)); err != nil {
				t.Fatal("revoke", err)
			}
			use("rollback", b, m2)
			for _, data := range [][]byte{a, again} {
				if _, err := v.admit(ctx, "receive", data, id, fingerprint(data)); err == nil {
					t.Fatal("revocation replay")
				}
			}
			if os.Chmod(filepath.Join(dir, fingerprint(b)+".age"), 0644) != nil {
				t.Fatal("fixture mode")
			}
			if _, err := v.admit(ctx, "verify", nil, id, fingerprint(b)); err == nil {
				t.Fatal("unsafe mode")
			}
		})
	}
}

func TestSnapshotTransferUnsafeStore(t *testing.T) {
	dir := t.TempDir()
	if os.Chmod(dir, 0755) != nil {
		t.Fatal("mode")
	}
	if _, err := openStore(dir); err == nil {
		t.Fatal("open directory")
	}
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("mode")
	}
	link := filepath.Join(t.TempDir(), "link")
	if os.Symlink(dir, link) != nil {
		t.Fatal("symlink")
	}
	if _, err := openStore(link); err == nil {
		t.Fatal("followed directory link")
	}
	if os.Symlink("missing", filepath.Join(dir, decisionFile)) != nil {
		t.Fatal("fixture")
	}
	if _, err := openStore(dir); err == nil {
		t.Fatal("followed selection link")
	}
}

// Run the actual write in a separate process, so no deferred cleanup
// can make a broken crash path look correct. Only ciphertext and public
// selection data cross the process boundary.
func TestSnapshotTransferProcessStop(t *testing.T) {
	if point := os.Getenv("B5_TEST_STOP_WRITER"); point != "" {
		if len(os.Args) < 3 || os.Args[len(os.Args)-1] != "private-writer-child" {
			t.Fatal("missing test marker")
		}
		v, err := openStore(".") // A relative path must never be accepted.
		if err == nil {
			v.close()
			t.Fatal("relative store")
		}
		dir, err := os.Getwd()
		if err != nil {
			t.Fatal("working directory")
		}
		v, err = openStore(dir)
		if err != nil {
			t.Fatal("child open")
		}
		v.checkpoint = func(stage string) error {
			if stage == point {
				return syscall.Kill(os.Getpid(), syscall.SIGKILL)
			}
			return nil
		}
		var d vaultDecision
		if json.NewDecoder(os.Stdin).Decode(&d) != nil || v.decide(d) != nil {
			t.Fatal("child write")
		}
		t.Fatal("interruption missing")
	}
	db, _ := newAdministratorDB(t)
	id, _ := age.GenerateX25519Identity()
	files, m := transferFixture(t)
	a := transferSample(t, db, id, files, m)
	files, m = transferFixture(t)
	b := transferSample(t, db, id, files, m)
	for _, point := range []string{"before-selection", "partial-selection", "after-selection"} {
		t.Run(point, func(t *testing.T) {
			v, dir := testStore(t)
			if _, err := v.admit(t.Context(), "receive", a, id, fingerprint(a)); err != nil {
				t.Fatal("initial")
			}
			if _, err := v.saveCiphertext(b); err != nil {
				t.Fatal("save")
			}
			d := v.decision
			d.Current, d.Previous = fingerprint(b), d.Current
			v.close()
			exe, err := os.Executable()
			if err != nil {
				t.Fatal("test executable")
			}
			cmd := exec.Command(exe, "-test.run=^TestSnapshotTransferProcessStop$", "private-writer-child")
			cmd.Dir = dir
			cmd.Env = []string{"B5_TEST_STOP_WRITER=" + point}
			cmd.Stdin = bytes.NewReader(testJSON(t, d))
			if err = cmd.Run(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("writer was not killed", err)
			}
			want := fingerprint(a)
			if point == "after-selection" {
				want = fingerprint(b)
			}
			next, err := openStore(dir)
			if err != nil {
				t.Fatal("reopen")
			}
			defer next.close()
			if _, err = next.admit(t.Context(), "verify", nil, id, want); err != nil {
				t.Fatal("wrong selection after crash")
			}
			entries, _ := os.ReadDir(dir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".pending-") {
					raw, err := next.read(e.Name(), 128<<10)
					if err != nil || !bytes.HasPrefix(testJSON(t, d), raw) {
						t.Fatal("unsafe residue")
					}
				}
			}
		})
	}
}

func TestSnapshotTransferInterrupt(t *testing.T) {
	db, _ := newAdministratorDB(t)
	id, _ := age.GenerateX25519Identity()
	files, m := transferFixture(t)
	a := transferSample(t, db, id, files, m)
	files, m = transferFixture(t)
	b := transferSample(t, db, id, files, m)
	for _, point := range []string{"before-file", "partial-file", "after-file", "before-selection", "partial-selection", "after-selection"} {
		t.Run(point, func(t *testing.T) {
			v, dir := testStore(t)
			if _, err := v.admit(t.Context(), "receive", a, id, fingerprint(a)); err != nil {
				t.Fatal("initial")
			}
			v.checkpoint = func(stage string) error {
				if strings.ReplaceAll(stage, fingerprint(b)+".age", "file") == point {
					return errors.New("stop")
				}
				return nil
			}
			_, err := v.admit(t.Context(), "receive", b, id, fingerprint(b))
			if err == nil || errors.Is(err, errDecisionUnknown) != (point == "after-selection") {
				t.Fatal("failure not distinguished", err)
			}
			want := fingerprint(a)
			if point == "after-selection" {
				want = fingerprint(b)
			}
			if v.decision.Current != want {
				t.Fatal("stale decision")
			}
			v.close()
			next, err := openStore(dir)
			if err != nil {
				t.Fatal("reopen", err)
			}
			defer next.close()
			if _, err = next.admit(t.Context(), "verify", nil, id, want); err != nil {
				t.Fatal("not recoverable", err)
			}
			entries, _ := os.ReadDir(dir)
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ".pending") {
					t.Fatal("residue")
				}
			}
		})
	}
}
