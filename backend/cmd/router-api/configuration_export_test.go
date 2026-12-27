package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func exportFixture(t *testing.T) configurationSources {
	t.Helper()
	owner := network.ConfirmedNetwork{Mode: "dhcp", Roles: roles.Active(), Revision: "8", Generation: strings.Repeat("a", 64),
		LAN:          network.LANConfig{Address: "192.0.2.1/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.60"},
		Reservations: []network.DHCPReservation{}, DNS: network.LANDNSConfig{Records: []network.DNSRecord{}}, Routing: network.RoutingConfig{Routes: []network.StaticRoute{}}}
	server := proxy.Server{Line: 43, Host: "canary.example.test", Port: 443, Credential: "canary-secret", Protocol: "hysteria2"}
	policy := proxy.Profile{Default: "group:canary", SubscriptionID: "canary-rev", Groups: []proxy.Group{{Name: "canary", Members: []int{43}, Selected: 43}}, Rules: []proxy.Rule{{Match: "suffix", Domain: "example.test", Target: "group:canary"}}}
	compiled, err := proxy.CompileProfile(proxy.ProfileChange{Profile: policy, Servers: []proxy.Server{server}})
	if err != nil {
		t.Fatal(err)
	}
	catalog := proxy.Subscription{Report: proxy.Report{ID: "canary-rev", Sources: []proxy.Source{{ID: "canary-id", Name: "canary", Managed: true, Interval: 45}}}, Feeds: map[string]string{"canary-id": "https://example.test/canary"}, Servers: []proxy.Server{server}}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	files := map[string]string{
		"reference/roles.json":                          marshal(owner.Roles),
		"reference/system.json":                         `{"release":"canary","hostname":"example-b5","clock":"NTP=yes\nTimezone=Etc/UTC\n"}`,
		"reference/services.json":                       `{"enabled":{"proxy":"enabled","zapret":"disabled","mqtt":"disabled","ddns":"enabled","monitor":"enabled"},"links":{"proxy":"generation-canary","zapret":"profile.12345678"}}`,
		"reference/tls.json":                            `{"tls":{"source":"local-reissue","fingerprint":"canary"},"tls-lan":{"source":"absent"}}`,
		"reference/schedule.json":                       marshal(archiveSchedule{Revision: "canary", Recipient: id.Recipient().String(), Enabled: true, Hours: 7, Keep: 3, MiB: 17}),
		"reference/wifi.json":                           `{"ssid":"canary","security":"wpa3","channel":6,"wired":true}`,
		"reference/sqm.json":                            `{"mode":"cake","up_kbit":1024,"down_kbit":2048,"overhead":10}`,
		"reference/wireguard.json":                      `{"client_revision":"canary","server_revision":"canary","server_public":"canary","server":{"address":"10.90.0.1/24","endpoint":"198.51.100.1:51820"},"peers":[{"name":"canary","allowed_ip":"10.90.0.2/32","zone":"lan","target":"192.0.2.14","public_key":"canary"}],"remote_public":"canary","client_public":"canary","client":{"selected":{"ipv4":"192.0.2.22","ipv6":"2001:db8::ab","mac":"02:00:00:00:00:22","mode":"kill"},"tunnel4":"10.88.0.1","tunnel6":"2001:db8:1::1","endpoint":"198.51.100.8:51820","dns":"198.51.100.90","keepalive":25,"allowed_ips":"0.0.0.0/0, ::/0"}}`,
		"reference/ddns.json":                           `{"Revision":"canary","Profiles":[{"id":"canary","type":"A","provider":"dual","device":"enp1s0","interface":"enp1s0","record":"demo.example.test","endpoint":"https://canary.example.test/nic/update","interval_seconds":120,"enabled":false}]}`,
		"reference/mqtt.json":                           `{"Revision":"canary","Settings":{"broker":"mqtts://canary.example.test:8883","client_id":"canary","topic_prefix":"canary","interval_seconds":90,"enabled":false}}`,
		"reference/monitor.json":                        `{"interval_seconds":91,"timeout_seconds":3,"targets":[{"name":"canary","kind":"tcp","path":"local","address":"127.0.0.1:8081"}]}`,
		managedDir + "monitor.json":                     `{"targets":[{"name":"canary","address":"192.0.2.33:443"}]}`,
		managedDir + "ddns.json":                        `{"endpoint":"https://canary.example.test/update","record":"node.example.test","address_url":"https://canary.example.test/ip"}`,
		managedDir + "mqtt.json":                        `{"broker":"mqtt://canary.example.test:1883","client_id":"canary","topic_prefix":"canary"}`,
		managedDir + "zapret/current/profile":           "alt11-tcp\n",
		managedDir + "zapret/current/exclude-hosts.txt": "^demo.example.test\n",
		managedDir + "failover.json":                    `{"lan_interface":"enp2s0","wan_interface":"enp1s0","lan_prefix":"192.0.2.0/24","lan_address":"192.0.2.1","target_ip":"198.51.100.44","probe_url":"https://canary.example.test/probe","ca_file":"/canary"}`,
		managedDir + "recovery.json":                    `{"group":"canary","probe_url":"https://example.test/canary","ca_file":"/canary"}`,
		agent.APIBackupSubscription:                     marshal(catalog),
		baseProxy:                                       `{"password":"canary"}`,
		activeProxy + "profile.json":                    marshal(policy), activeProxy + "config.json": string(compiled),
	}
	src := configurationSources{network: owner}
	for name, raw := range files {
		src.files = append(src.files, agent.BackupConfig{Name: name, Data: []byte(raw)})
	}
	return src
}

func TestConfigurationExport(t *testing.T) {
	ctx := t.Context()
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	db, password := newAdministratorDB(t)
	token, err := authsession.Create(ctx, db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a := newAPIWithRegistry(db, nil).owner
	src := exportFixture(t)
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	calls := 0
	read := func(context.Context) (configurationSources, error) { calls++; return src, nil }
	request := func(cookie, header, site string, status int) []byte {
		t.Helper()
		r := httptest.NewRequest("GET", "https://router.test/api/config/export", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
		r.Header.Set("X-Router-Export", header)
		r.Header.Set("Sec-Fetch-Site", site)
		w := httptest.NewRecorder()
		a.serveConfiguration(w, r, read)
		h := w.Header()
		if w.Code != status || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("boundary", w.Code, status)
		}
		if status == 200 {
			if h.Get("Content-Type") != "application/json; charset=utf-8" || h.Get("Content-Disposition") != `attachment; filename="router-configuration.json"` {
				t.Fatal("unsafe download headers")
			}
		} else if h.Get("Content-Disposition") != "" || bytes.Contains(w.Body.Bytes(), []byte("sections")) {
			t.Fatal("partial download")
		}
		all := fmt.Sprint(h) + w.Body.String() + logs.String()
		for _, marker := range []string{"canary", "age1", token, password, "enp1s0", "enp2s0", "wlp3s0", "admin.password_hash", "https://"} {
			if strings.Contains(all, marker) {
				t.Fatal("private marker in body, headers or logs")
			}
		}
		return w.Body.Bytes()
	}
	request("canary", "1", "", 401)
	request(token, "1", "same-origin", 403)
	if err := admin.ChangePassword(ctx, db, password, password+"-replacement"); err != nil {
		t.Fatal(err)
	}
	token, err = authsession.Create(ctx, db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	request(token, "", "", 403)
	request(token, "1", "cross-site", 403)
	if calls != 0 {
		t.Fatal("unauthorized source access")
	}
	if _, err := db.Exec(`INSERT INTO settings(key,value) VALUES ('admin.session_policy','{"idle":30,"absolute":360}');
 INSERT INTO device_profiles(zone,mac,name,comment,revision) VALUES('lan','02:00:00:00:00:12','Узел','Учебный пример',1),('lan','02:00:00:00:00:13','','',0)`); err != nil {
		t.Fatal(err)
	}
	changes := func() int {
		var n int
		if err := db.QueryRow("SELECT total_changes()").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := changes()
	first := request(token, "1", "same-origin", 200)
	if !bytes.Equal(first, request(token, "1", "", 200)) || changes() != before {
		t.Fatal("export changed state")
	}
	doc, err := portable.Decode(first)
	if err != nil {
		t.Fatal(err)
	}
	s := doc.Sections.Services
	if len(doc.Sections.Devices.Items) != 1 || doc.Sections.Devices.Items[0].Name != "Узел" || s.DDNS[1].Enabled || s.MQTT[1].Enabled || len(s.VPN.Server.Peers) != 1 || s.VPN.Client == nil || s.Schedule.Hours != 7 || s.Panel.Idle != 30 || s.Recovery.Group != s.Transport.Routing.Groups[0].ID {
		t.Fatal("incomplete projection")
	}
	if os.Getenv("B5_SYNTHETIC_GOLDEN") == "1" {
		fmt.Print(string(first))
	} else {
		golden, err := os.ReadFile("../../internal/portable/testdata/full-v1.json")
		if err != nil || !bytes.Equal(first, bytes.ReplaceAll(golden, []byte("\r\n"), []byte("\n"))) {
			t.Fatal("synthetic reference differs", err)
		}
	}
	if _, err = db.Exec(`UPDATE device_profiles SET name='Лаборатория',revision=revision+1 WHERE name='Узел'`); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.Replace(first, []byte("Узел"), []byte("Лаборатория"), 1), request(token, "1", "", 200)) {
		t.Fatal("unexpected differences")
	}
	read = func(context.Context) (configurationSources, error) {
		return configurationSources{}, errors.New("canary")
	}
	request(token, "1", "", 503)
	read = func(context.Context) (configurationSources, error) {
		calls++
		out := src
		out.network.Revision = fmt.Sprint(calls)
		return out, nil
	}
	request(token, "1", "", 409)
	read = func(context.Context) (configurationSources, error) {
		_, err := db.Exec("UPDATE device_profiles SET revision=revision+1")
		return src, err
	}
	request(token, "1", "", 409)
	src.files = append(src.files, agent.BackupConfig{Name: "reference/canary.json", Data: []byte("canary")})
	read = func(context.Context) (configurationSources, error) { return src, nil }
	request(token, "1", "", 503)
	src.files = src.files[:len(src.files)-1]
	if err := os.WriteFile(filepath.Join(proxyStateDirectory(), restoreJournalName), nil, 0600); err != nil {
		t.Fatal(err)
	}
	request(token, "1", "", 409)
	if err := os.Remove(filepath.Join(proxyStateDirectory(), restoreJournalName)); err != nil {
		t.Fatal(err)
	}
	read = func(context.Context) (configurationSources, error) {
		return src, authsession.Revoke(ctx, db, token)
	}
	request(token, "1", "", 401)
}
