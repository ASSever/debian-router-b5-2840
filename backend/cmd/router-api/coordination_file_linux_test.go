package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/configplan"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func TestConfigurationFileBoundary(t *testing.T) {
	db, password := newAdministratorDB(t)
	if err := admin.ChangePassword(t.Context(), db, password, password+"-changed"); err != nil {
		t.Fatal(err)
	}
	token, err := authsession.Create(t.Context(), db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a := newAPIWithRegistry(db, nil).owner
	body, _ := json.Marshal(fileForm{Password: password + "-changed", Confirm: true, Format: "json", Document: "{}"})
	req := func(route, origin, input string, status int) {
		r := httptest.NewRequest("POST", "https://router.test"+route, strings.NewReader(input))
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8081}))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Forwarded-For", "192.0.2.100")
		r.Header.Set("X-Forwarded-Host", network.LANHostname)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		w := httptest.NewRecorder()
		a.configurationOperation(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), password) || strings.Contains(w.Body.String(), token) {
			t.Fatalf("expected %d, received %d", status, w.Code)
		}
	}
	const origin = "https://router.test"
	req(fileApplyRoute, "", string(body), 403)
	req(fileApplyRoute, "https://other.invalid", string(body), 403)
	req(fileApplyRoute, origin, strings.Replace(string(body), "\"confirm\":true", "\"confirm\":true,\"confirm\":true", 1), 400)
	req(fileApplyRoute, origin, strings.Replace(string(body), "\"format\"", "\"Format\"", 1), 400)
	req(fileApplyRoute, origin, strings.Replace(string(body), "-changed", "-invalid", 1), 403)
	req(fileApplyRoute, origin, string(body), 428)
	decision, _ := json.Marshal(fileForm{Password: password + "-changed", Confirm: true, ID: strings.Repeat("a", 32), Proof: strings.Repeat("0", 64), ClientVerified: true})
	req(fileConfirmRoute, origin, string(decision), 409)
}

func TestConfigurationFileIngress(t *testing.T) {
	r := httptest.NewRequest("GET", "https://router.home.arpa:8443"+fileStatusRoute, nil)
	r.RemoteAddr = "192.0.2.100:49832"
	r.Header.Set("X-Forwarded-Host", network.LANHostname)
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 8443}))
	r.TLS.ServerName = "other.invalid"
	if gateway, _ := fileIngress(r); gateway != "" {
		t.Fatal("untrusted SNI")
	}
	r.TLS.ServerName = network.LANHostname
	gw, conn := fileIngress(r)
	if gw != "192.0.2.1" || !validRevision(conn) {
		t.Fatal("unexpected LAN address")
	}
	r.RemoteAddr = "192.0.2.100:49833"
	if _, next := fileIngress(r); next == conn {
		t.Fatal("reused socket identity")
	}
	p := configplan.New(nil)
	proof := p.FileReadback("a", "op", gw)
	for _, other := range []string{p.FileReadback("b", "op", gw), p.FileReadback("a", "other", gw), p.FileReadback("a", "op", "192.0.2.2")} {
		if proof == other {
			t.Fatal("readback not scoped")
		}
	}
}

func TestConfigurationFileLookup(t *testing.T) {
	c := trialTest(t.TempDir())
	c.foundation = true
	c.file = true
	meta := &fileDecision{Classes: "lan,schedule", Key: strings.Repeat("c", 64), Connection: strings.Repeat("e", 64), Expires: 10, Previous: "192.0.2.1", Gateway: "198.51.100.1", Network: true}
	if !meta.valid() {
		t.Fatal("invalid fixture")
	}
	j := &coordJournal{ID: c.prefix(2) + strings.Repeat("2", 16), File: meta, Stage: "waiting", Window: &trialWindow{initialBoot, 1000, 1000 + foundationDurationUS}}
	log := coordLog{Version: 1, Next: 2}
	retry := agent.FileCommand{Action: "lookup", Key: meta.Key}
	first, e := c.fileLookup(retry, log, j)
	if e != nil || first.Stage != "waiting" || first.Revision != "2" || first.Deadline.Sub(first.Now) != 120*time.Second {
		t.Fatal("wrong deadline")
	}
	retry.Key = strings.Repeat("a", 64)
	if _, e = c.fileLookup(retry, log, j); e != errCoordBusy {
		t.Fatal("changed candidate inherited pending operation")
	}
	j.Stage = "rolled-back"
	j.File.Reason = "expired"
	log.Closed = append(log.Closed, j.receipt())
	retry.Key = meta.Key
	final, e := c.fileLookup(retry, log, nil)
	if e != nil || final.Stage != "rolled-back" || final.Reason != "expired" || final.ID != first.ID {
		t.Fatal("wrong final receipt")
	}
	raw, _ := json.Marshal(final)
	if strings.Contains(string(raw), meta.Key) || strings.Contains(string(raw), meta.Connection) {
		t.Fatal("private digest exposed")
	}
}

func TestConfigurationFileServices(t *testing.T) {
	s := portable.Services{Schedule: portable.BackupPolicy{Keep: 7, Hours: 24, MiB: 128}}
	old := portable.Sections{Services: &s}
	next := s
	next.Schedule.Keep = 6
	in, err := fileServices(old, portable.Sections{Services: &next})
	if err != nil || in.Schedule == nil || in.Schedule.Keep != 6 {
		t.Fatal("retention not mapped")
	}
	for _, edit := range []func(*portable.Services){
		func(v *portable.Services) { v.System.Hostname = "other" },
		func(v *portable.Services) { v.Schedule.Recipient = "backup-recipient" },
		func(v *portable.Services) { v.Schedule.Enabled = true },
		func(v *portable.Services) { v.Panel.LAN = "installed-reissue" },
		func(v *portable.Services) { v.DDNS = []portable.DDNSProfile{{ID: "manual"}} },
	} {
		v := next
		edit(&v)
		if _, err := fileServices(old, portable.Sections{Services: &v}); err == nil {
			t.Fatal("unsafe or partial service change accepted")
		}
	}
}
