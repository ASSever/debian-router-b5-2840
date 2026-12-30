package network

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testIGDPolicy() igdPolicy {
	return igdPolicy{Devices: map[string]string{igdClient: "02:00:00:00:00:10", "192.0.2.11": "02:00:00:00:00:11"}, Forwards: []PortForward{}}
}
func testIGDRequest(ip string, port uint16) igdRequest {
	return igdRequest{Action: igdAdd, Source: ip, Target: ip, Protocol: "TCP", Internal: 40001, External: port, Seconds: 30}
}
func testIGDRegistry(t *testing.T, p igdPolicy) *igdRegistry {
	t.Helper()
	var serial uint32
	nextMark := func() (uint32, error) { serial++; return serial | 0x80000000, nil }
	r, err := newIGDRegistry(p, func(string, string, time.Time) bool { return true }, nextMark, func(igdGrants) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestIGDManualOwnership(t *testing.T) {
	for _, tc := range []struct {
		fields   string
		tcp, udp int
	}{
		{`"protocol":"tcp"`, 718, 0},
		{`"protocol":"udp","enabled":true`, 0, 718},
		{`"protocol":"tcp+udp","enabled":true`, 718, 718},
		{`"protocol":"tcp+udp","enabled":false`, 606, 606},
	} {
		for _, end := range []int{0, 40003, 40005} {
			p := testIGDPolicy()
			raw := fmt.Sprintf(`[{%s,"wan_port":40003,"wan_end":%d,"lan_port":41001,"lan_address":"192.0.2.11"}]`, tc.fields, end)
			if err := json.Unmarshal([]byte(raw), &p.Forwards); err != nil {
				t.Fatal(err)
			}
			for port := 40002; port <= 40006; port++ {
				for proto, code := range map[string]int{"TCP": tc.tcp, "UDP": tc.udp} {
					r := testIGDRegistry(t, p)
					want := 0
					if port >= 40003 && port <= max(40003, end) {
						want = code
					}
					q := testIGDRequest(igdClient, uint16(port))
					q.Protocol = proto
					if got := r.apply(q); got != want {
						t.Fatalf("%s %d %s got %d want %d", raw, port, proto, got, want)
					}
					if want != 0 && len(r.grants) != 0 {
						t.Fatal("conflict was committed")
					}
				}
			}
		}
	}
}

func TestIGDRegistration(t *testing.T) {
	p := testIGDPolicy()
	r := testIGDRegistry(t, p)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	q := testIGDRequest(igdClient, 40000)
	key := igdKey{igdWAN, q.Protocol, q.External}
	if r.apply(q) != 0 {
		t.Fatal("first")
	}
	g := r.grants[key]
	if g.Owner != p.Devices[igdClient] || g.Source != q.Source || g.Target != q.Target || g.Internal != q.Internal || !g.Issued.Equal(now) || g.Expires.Sub(g.Issued) != 30*time.Second {
		t.Fatal(g)
	}
	now = now.Add(10 * time.Second)
	q.Seconds = 600
	if r.apply(q) != 0 || len(r.grants) != 1 || r.grants[key].Expires.Sub(now) != 600*time.Second {
		t.Fatal("renewal")
	}
	q.Protocol = "UDP"
	if r.apply(q) != 0 || len(r.grants) != 2 {
		t.Fatal("independent UDP")
	}
	before := maps.Clone(r.grants)
	q.External = 40001
	if r.apply(q) != 501 {
		t.Fatal("device quota")
	}
	r.binding = func(string, string, time.Time) bool { return false }
	if r.apply(q) != 606 {
		t.Fatal("unknown binding")
	}
	r.binding = func(string, string, time.Time) bool { return true }
	q = testIGDRequest("192.0.2.11", 40001)
	r.commit = func(igdGrants) error { return errors.New("batch failed") }
	if r.apply(q) != 501 || !maps.Equal(before, r.grants) {
		t.Fatal("partial failure")
	}
	r.commit = func(igdGrants) error { return nil }
	now = now.Add(600 * time.Second)
	if r.apply(q) != 0 || len(r.grants) != 1 {
		t.Fatal("exact expiry")
	}
	for i := range igdSegmentLimit - 1 {
		other := igdKey{igdWAN, "UDP", uint16(40000 + i)}
		r.grants[other] = igdGrant{igdKey: other, Expires: now.Add(time.Minute), Owner: fmt.Sprint(i)}
	}
	if r.apply(testIGDRequest(igdClient, 40009)) != 501 || r.apply(q) != 0 {
		t.Fatal("service quota or renewal")
	}
}

func TestIGDConcurrentClients(t *testing.T) {
	for _, port := range []uint16{40000, 40009} {
		for range 24 {
			r := testIGDRegistry(t, testIGDPolicy())
			done := make(chan int, 2)
			for ip := range r.owners {
				go func() { done <- r.apply(testIGDRequest(ip, port)) }()
			}
			x, y := <-done, <-done
			if min(x, y) != 0 || max(x, y) != 718 || len(r.grants) != 1 {
				t.Fatal(x, y)
			}
			g := r.grants[igdKey{igdWAN, "TCP", port}]
			for ip := range r.owners {
				if ip == g.Source {
					continue
				}
				rem := igdRequest{Action: igdDelete, Source: ip, External: port, Protocol: "TCP"}
				if r.apply(rem) != 606 || r.apply(testIGDRequest(ip, port)) != 718 || r.grants[g.igdKey] != g {
					t.Fatal("ownership changed")
				}
			}
		}
	}
}

func TestIGDBindingEvidence(t *testing.T) {
	const row = "2000 02:00:00:00:00:10 192.0.2.10 * *\n"
	check := func(s string, n int64) bool {
		return igdLeaseMatches(s, igdClient, testIGDPolicy().Devices[igdClient], time.Unix(n, 0))
	}
	if !check(row, 1999) || check(row, 2000) {
		t.Fatal("duration")
	}
	for _, invalid := range []string{"", row + row, row + "bad", strings.Replace(row, ".10 ", ".11 ", 1), strings.Replace(row, ":10 ", ":11 ", 1)} {
		if check(invalid, 1500) {
			t.Fatal("ambiguous evidence")
		}
	}
}

func TestIGDMappingEnvelope(t *testing.T) {
	body := `<s:Envelope xmlns:s="` + igdSOAP + `"><s:Body><u:AddPortMapping xmlns:u="` + igdService + `"><NewRemoteHost/><NewExternalPort>40000</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>40001</NewInternalPort><NewInternalClient>192.0.2.10</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>test</NewPortMappingDescription><NewLeaseDuration>30</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>`
	calls := 0
	ep := igdEndpoint{clients: map[string]bool{igdClient: true}, dispatch: func(q igdRequest) int {
		calls++
		if q != testIGDRequest(igdClient, 40000) {
			t.Fatal(q)
		}
		return 0
	}}
	for i, raw := range []string{body, body + body, strings.Replace(body, "<NewRemoteHost/>", "<NewRemoteHost>*</NewRemoteHost>", 1),
		strings.Replace(body, "<NewProtocol>", "<NewProtocol/><NewProtocol>", 1), strings.Replace(body, "40000", "65536", 1),
		strings.Replace(body, "test", "<x/>", 1), strings.Replace(body, "<NewEnabled>1", "<NewEnabled>0", 1),
		strings.Replace(body, "<NewProtocol>", `<NewProtocol xmlns="foreign">`, 1), strings.Replace(body, "30", "-1", 1)} {
		req := httptest.NewRequest("POST", "/control", strings.NewReader(raw))
		req.RemoteAddr = igdClient + ":42000"
		req.Host = igdHTTP
		req.Header.Set("X-Forwarded-For", "192.0.2.11")
		req.Header.Set("Content-Type", "text/xml")
		req.Header.Set("SOAPAction", `"`+igdService+"#"+igdAdd+`"`)
		w := httptest.NewRecorder()
		ep.ServeHTTP(w, req)
		if (i == 0 && w.Code != 200) || (i > 0 && !strings.Contains(w.Body.String(), "<errorCode>402</errorCode>")) || calls != 1 {
			t.Fatal(i, w.Body.String())
		}
	}
}
