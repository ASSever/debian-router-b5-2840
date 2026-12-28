package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

func snapshotFixture(files []agent.BackupConfig) []agent.BackupConfig {
	return append(files,
		agent.BackupConfig{Name: "reference/roles.json", Data: []byte(`{"wan":"enp1s0","lan":"enp2s0","management":"wlp3s0"}`)},
		agent.BackupConfig{Name: "reference/system.json", Data: []byte(`{"release":"lab","hostname":"test-node","clock":"NTP=yes"}`)},
		agent.BackupConfig{Name: "reference/wireguard.json", Data: []byte(`{"client_revision":"initial","server_revision":"initial"}`)},
		agent.BackupConfig{Name: "reference/tls.json", Data: []byte(`{"tls":{"source":"local-reissue"}}`)},
		agent.BackupConfig{Name: "reference/services.json", Data: []byte(`{"enabled":{"monitor":"disabled"},"links":{}}`)},
		agent.BackupConfig{Name: "reference/schedule.json", Data: []byte(`{"revision":"test","hours":8,"keep":3,"mib":17,"enabled":false}`)},
	)
}

func legacyV3(ctx context.Context, db *sql.DB, out *bytes.Buffer, configs []agent.BackupConfig) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var image bytes.Buffer
	if err = snapshotBackupDB(ctx, conn, &image); err != nil {
		return err
	}
	settings, err := database.ReadRestoreSettings(ctx, image.Bytes(), 2)
	if err != nil {
		return err
	}
	now := time.Now()
	f := describeSnapshot(now, settings, configs)
	f.Version = 3
	return writeSnapshot(ctx, out, &image, now, configs, f)
}

func TestSnapshotTwoGenerations(t *testing.T) {
	db, _ := newAdministratorDB(t)
	for _, kind := range []string{"subscription", "network", "empty", "gone"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			load := func(context.Context) ([]agent.BackupConfig, error) {
				calls++
				if kind == "empty" {
					return nil, nil
				}
				if calls == 2 && kind == "network" {
					return nil, errSnapshotBusy
				}
				id := "first"
				if calls == 2 && kind == "subscription" {
					id = "second"
				}
				files := snapshotFixture(nil)
				if calls != 2 || kind != "gone" {
					files = append(files, agent.BackupConfig{Name: agent.APIBackupSubscription, Data: []byte(`{"report":{"id":"` + id + `"}}`)})
				}
				return files, nil
			}
			var raw bytes.Buffer
			err := captureSnapshot(t.Context(), db, &raw, time.Now(), false, load)
			if raw.Len() != 0 || err == nil || (kind != "empty" && !errors.Is(err, errSnapshotBusy)) {
				t.Fatal("mixed or silent replacement", err)
			}
		})
	}
}

func TestSnapshotClassLedger(t *testing.T) {
	db, _ := newAdministratorDB(t)
	if _, err := db.Exec(`INSERT INTO settings(key,value) VALUES ('admin.session_policy','{"idle":30,"absolute":360}'),('desired.config','{"revision":7}');
 INSERT INTO device_profiles(zone,mac,name,comment,offline_after_minutes,revision) VALUES('lan','02:00:00:00:00:12','unit-12','lab',22,4)`); err != nil {
		t.Fatal(err)
	}
	_, net := inputPair(t)
	configs := snapshotFixture(net[:2:2])
	server := proxy.Server{Line: 43, Host: "transport.example.test", Port: 443, Credential: "synthetic-marker", Protocol: "hysteria2"}
	policy := proxy.Profile{Default: "group:remote", SubscriptionID: "catalog-7", Groups: []proxy.Group{{Name: "remote", Members: []int{43}, Selected: 43}}}
	profile, _ := json.Marshal(policy)
	compiled, err := proxy.CompileProfile(proxy.ProfileChange{Profile: policy, Servers: []proxy.Server{server}})
	if err != nil {
		t.Fatal(err)
	}
	catalog, _ := json.Marshal(proxy.Subscription{Report: proxy.Report{ID: "catalog-7"}, Servers: []proxy.Server{server}})
	for i := range configs {
		if configs[i].Name == "reference/services.json" {
			configs[i].Data = []byte(`{"enabled":{"proxy":"disabled","zapret":"disabled"},"links":{"proxy":"generation-33","zapret":"profile.12345678"}}`)
		}
	}
	tests := map[string]string{
		"etc/systemd/network/09-router-wan.network": `# router-wan-line {"config":{"vlan_id":0,"priority":0,"mtu":1488,"mac":""},"baseline":{"mac":"02:00:00:00:00:05","mtu":1500},"protocol":"pppoe"}
[Match]
Name=enp1s0

[Link]
MACAddress=02:00:00:00:00:05
MTUBytes=1488

[Network]
LinkLocalAddressing=no
IPv6AcceptRA=no
DHCP=no
`,
		agentDir + "pppoe-active/options": `plugin pppoe.so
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
password "synthetic-marker"
`,
		agentDir + "proxy-routing/active/profile.json":  string(profile),
		agentDir + "proxy-routing/active/config.json":   string(compiled),
		managedDir + "zapret/current/profile":           "test-profile-12",
		managedDir + "zapret/current/exclude-hosts.txt": "except.example.test\n",
		"reference/monitor.json":                        `{"interval_seconds":91,"timeout_seconds":3,"targets":[{"name":"lab-9","kind":"tcp","path":"local","address":"127.0.0.1:8081"}]}`,
		"reference/mqtt.json":                           `{"Settings":{"enabled":false,"topic_prefix":"quiet-22"}}`,
		"reference/ddns.json":                           `{"Profiles":[{"enabled":false,"id":"lab-17"}]}`,
		"reference/sqm.json":                            `{"up_kbit":817,"down_kbit":2560,"mode":"cake"}`,
		"reference/wifi.json":                           `{"ssid":"radio-9","channel":9,"security":"wpa3"}`,
		agentDir + "lan-dns-settings.json":              `{"primary":"192.0.2.53","resolver":{"transport":"udp","filter":{"block":["ads.example.test"],"allow":[],"scopes":[]}}}`,
		agentDir + "firewall.json":                      `{"zone_revision":2,"interfaces":{}}`,
		agentDir + "firewall-rules.json":                `{"forwards":[{"name":"lab-9","enabled":false,"protocol":"tcp","wan_port":11022,"lan_port":8080,"lan_address":"192.0.2.120"}]}`,
		agentDir + "routing.json":                       `{"routes":[{"destination":"203.0.113.0/24","gateway":"192.0.2.2"}],"backup_wan":{"device":"spare2","address":"198.51.100.11/24","gateway":"198.51.100.1"}}`,
		agent.APIBackupSubscription:                     string(catalog),
		managedDir + "failover.json":                    `{"lan_interface":"enp2s0","wan_interface":"enp1s0","lan_prefix":"192.0.2.0/24","lan_address":"192.0.2.1","target_ip":"198.51.100.27","probe_url":"https://test.example.test/check","interval_seconds":23}`,
		managedDir + "recovery.json":                    `{"group":"remote","probe_url":"https://test.example.test/recovery","expected_status":204,"interval_seconds":19}`,
		"etc/debian-router-sing-box.json":               `{"lab":"transport-6"}`,
		"etc/systemd/network/20-router-dhcp.hosts":      "02:00:00:00:00:12,192.0.2.120\n",
	}
	for name, value := range tests {
		configs = append(configs, agent.BackupConfig{Name: name, Data: []byte(value)})
	}
	read := func(checkMatrix bool) restoreArchive {
		var raw bytes.Buffer
		if err := captureSnapshot(t.Context(), db, &raw, time.Now(), true, func(context.Context) ([]agent.BackupConfig, error) { return configs, nil }); err != nil {
			t.Fatal(err)
		}
		a, err := parseRestoreArchive(t.Context(), raw.Bytes(), "")
		if err != nil {
			t.Fatal(err)
		}
		if checkMatrix {
			checkSnapshotMatrix(t, raw.Bytes(), a)
		}
		for path, value := range tests {
			switch path {
			case agent.APIBackupSubscription, pppOptions, baseProxy, activeProxy + "config.json", activeProxy + "profile.json":
				if a.resources[path] != nil {
					t.Fatal("private member in ordinary backup")
				}
				continue
			}
			if string(a.resources[path]) != value {
				t.Fatal(path)
			}
		}
		for _, data := range a.resources {
			if bytes.Contains(data, []byte("synthetic-marker")) || bytes.Contains(data, []byte("lab-user")) {
				t.Fatal("secret in ordinary snapshot")
			}
		}
		if !bytes.Contains(a.resources[pppReference], []byte("1472")) || !bytes.Contains(a.resources[proxyReference], []byte("remote")) || !bytes.Contains(a.resources[subscriptionReference], []byte("transport.example.test")) {
			t.Fatal("missing comparison values")
		}
		return a
	}
	first := read(true)
	if len(first.profiles) != 1 || first.profiles[0].Name != "unit-12" || len(first.format.Coverage) != 36 {
		t.Fatal("coverage")
	}
	for _, row := range first.format.Coverage {
		if row.Use != "excluded" && row.Absent != "" {
			t.Fatal("uncovered fixture", row.ID)
		}
		if (len(row.Members) == 0) != (row.Absent != "") || row.Adapter != 1 {
			t.Fatal("inconsistent evidence", row.ID)
		}
	}
	next := read(false)
	if !reflect.DeepEqual(first.format.Coverage, next.format.Coverage) || first.format.Revision != next.format.Revision {
		t.Fatal("unstable inventory")
	}
	for i := range configs {
		if configs[i].Name == "reference/monitor.json" {
			tests[configs[i].Name] = `{"interval_seconds":92,"timeout_seconds":3,"targets":[{"name":"lab-9","kind":"tcp","path":"local","address":"127.0.0.1:8081"}]}`
			configs[i].Data = []byte(tests[configs[i].Name])
		}
	}
	changed := read(false)
	if first.format.APIGeneration != changed.format.APIGeneration || first.format.AgentGeneration == changed.format.AgentGeneration || first.format.Revision == changed.format.Revision {
		t.Fatal("incorrect source generation")
	}
	for i := range configs {
		if configs[i].Name != agent.APIBackupSubscription {
			continue
		}
		configs[i].Data = bytes.ReplaceAll(configs[i].Data, []byte("synthetic-marker"), []byte("different-marker"))
		var raw bytes.Buffer
		err := captureSnapshot(t.Context(), db, &raw, time.Now(), true, func(context.Context) ([]agent.BackupConfig, error) { return configs, nil })
		if !errors.Is(err, errSnapshotBusy) || raw.Len() != 0 {
			t.Fatal("mixed endpoints", err)
		}
	}
}

func TestSnapshotNoUnprotectedCredentials(t *testing.T) {
	db, _ := newAdministratorDB(t)
	for _, file := range []agent.BackupConfig{
		{Name: agentDir + "pppoe-active/options", Data: []byte("password synthetic-marker")},
		{Name: agent.APIBackupSubscription, Data: []byte(`{"report":{"id":"one"},"feeds":{"s":"https://test.invalid/synthetic-marker"},"servers":[{"credential":"synthetic-marker"}]}`)},
		{Name: agentDir + "proxy-routing/active/config.json", Data: []byte(`{"outbounds":[{"password":"synthetic-marker"}]}`)},
		{Name: "etc/debian-router-sing-box.json", Data: bytes.Replace([]byte(directTemplate), []byte(`"tag":"direct"`), []byte(`"tag":"synthetic-marker","tag":"direct"`), 1)},
		{Name: managedDir + "mqtt.json", Data: []byte(`{"broker":"synthetic-marker"}`)},
	} {
		var out bytes.Buffer
		err := captureSnapshot(t.Context(), db, &out, time.Now(), false, func(context.Context) ([]agent.BackupConfig, error) {
			return snapshotFixture([]agent.BackupConfig{file}), nil
		})
		if !errors.Is(err, errBackupNeedsEncryption) || out.Len() != 0 {
			t.Fatal("unprotected output", file.Name, err)
		}
	}
}

func TestSnapshotInventoryTamper(t *testing.T) {
	db, _ := newAdministratorDB(t)
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var image bytes.Buffer
	if err = snapshotBackupDB(t.Context(), conn, &image); err != nil {
		t.Fatal(err)
	}
	settings, err := database.ReadRestoreSettings(t.Context(), image.Bytes(), 2)
	if err != nil {
		t.Fatal(err)
	}
	files := snapshotFixture(nil)
	f := describeSnapshot(time.Now(), settings, files)
	if err = f.inventory(settings, image.Len(), files); err != nil {
		t.Fatal(err)
	}
	members := map[string][]byte{"database/router.db": image.Bytes()}
	for _, file := range files {
		members["configs/"+file.Name] = file.Data
	}
	check := func(valid bool) {
		members["format.json"], _ = json.Marshal(f)
		var sums bytes.Buffer
		for name, data := range members {
			if name != "SHA256SUMS" {
				fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), name)
			}
		}
		members["SHA256SUMS"] = sums.Bytes()
		if _, err := validateMembers(t.Context(), members); (err == nil) != valid {
			t.Fatal("recomputed manifest", err)
		}
	}
	check(true)
	f.Coverage[0].Bytes++
	check(false)
	f.Coverage[0].Bytes--
	f.AgentGeneration, f.APIGeneration = f.APIGeneration, f.AgentGeneration
	check(false)
	f.AgentGeneration, f.APIGeneration = f.APIGeneration, f.AgentGeneration
	delete(members, "configs/reference/services.json")
	check(false)
	for _, raw := range []string{"", "null", "{}", "{"} {
		x := append(snapshotFixture(nil), agent.BackupConfig{Name: "reference/ddns.json", Data: []byte(raw)})
		if f.inventory(settings, image.Len(), x) == nil {
			t.Fatal("empty replacement")
		}
	}
	if validFormatObject([]byte(`{"version":3,"created_at":"x","coverage":null}`)) {
		t.Fatal("unsupported legacy fields")
	}
}

func TestSnapshotDownloadUnlock(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIRECTORY", dir)
	lock := new(sync.RWMutex)
	handler := guardRestoreWithLock(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if lock.TryRLock() {
			t.Fatal("not held")
		}
		finishDownloadCapture(r.Context())
		if !lock.TryRLock() {
			t.Fatal("held while serving")
		}
		lock.RUnlock()
		release, err := stateBarrier(true)
		if err != nil {
			t.Fatal(err)
		}
		release()
		finishDownloadCapture(r.Context())
	}), lock)
	for _, path := range []string{"/api/backup", encryptedRoute} {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", path, nil))
	}
}

func TestSnapshotScheduleRead(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	data, _ := json.Marshal(archiveSchedule{Hours: 37, Keep: 2, MiB: 17, Revision: "disabled"})
	path := putInput(t, dir, scheduleFile, data)
	before := inputEvidence(t, path)
	files, err := apiReferences(root, dir)
	if err != nil || len(files) != 2 || !bytes.Equal(files[0].Data, data) || !reflect.DeepEqual(before, inputEvidence(t, path)) {
		t.Fatal("disabled schedule", err)
	}
}
