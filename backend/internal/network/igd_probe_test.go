package network

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIGDDiscovery(t *testing.T) {
	t.Parallel()
	packet := "M-SEARCH * HTTP/1.1\r\nHost: " + igdSSDP + "\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: " + igdDevice + "\r\n\r\n"
	for st, want := range map[string]string{igdDevice: igdDevice, "ssdp:all": "upnp:rootdevice", "upnp:rootdevice": "upnp:rootdevice", igdService: "", "": "", "upnp:rootdevice\r\nST: ssdp:all": ""} {
		if got := igdSearch([]byte(strings.Replace(packet, igdDevice, st, 1))); got != want {
			t.Errorf("%q => %q", st, got)
		}
	}
	for _, bad := range []string{
		packet + packet, packet + "x", strings.Repeat("x", 1025), strings.Replace(packet, "MX: 1", "MX: 9", 1),
		strings.Replace(packet, igdSSDP, igdHTTP, 1), strings.Replace(packet, "M-SEARCH", "NOTIFY", 1),
		strings.Replace(packet, "MAN:", "X:", 1), strings.Replace(packet, "MX:", "MX: 2\r\nMX:", 1),
	} {
		if igdSearch([]byte(bad)) != "" {
			t.Fatal("accepted invalid discovery")
		}
	}
	if !strings.Contains(igdReply(igdDevice), "LOCATION: http://"+igdHTTP+"/root.xml\r\n") {
		t.Fatal("wrong location")
	}
	for _, tc := range []struct {
		ip   string
		port int
		ok   bool
	}{
		{igdClient, 30000, true}, {igdClient, 190, false}, {"192.0.2.11", 40000, false}, {igdExternal, 1024, false}, {"::1", 1900, false},
	} {
		if igdAllowed(&net.UDPAddr{IP: net.ParseIP(tc.ip), Port: tc.port}) != tc.ok {
			t.Error(tc)
		}
	}
}

func TestIGDControl(t *testing.T) {
	envelope := fmt.Sprintf(`<?xml version="1.0"?><s:Envelope xmlns:s="%s"><s:Body><u:%s xmlns:u="%s"/></s:Body></s:Envelope>`, igdSOAP, igdAction, igdService)
	control := func(body string) *http.Request {
		r := httptest.NewRequest("POST", "/control", strings.NewReader(body))
		r.Host = igdHTTP
		r.RemoteAddr = igdClient + ":42000"
		r.Header.Set("SOAPAction", `"`+igdService+"#"+igdAction+`"`)
		r.Header.Set("Content-Type", "text/xml; charset=utf-8")
		return r
	}
	check := func(r *http.Request, status int, needle string) {
		t.Helper()
		w := httptest.NewRecorder()
		igdHandle(w, r)
		if w.Code != status || !strings.Contains(w.Body.String(), needle) || (status != 200 && strings.Contains(w.Body.String(), igdExternal)) {
			t.Errorf("status %d, want %d with %q", w.Code, status, needle)
		}
	}
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) { t.Parallel(); check(control(envelope), 200, igdExternal) })
	}
	for _, body := range []string{
		strings.Replace(envelope, igdService, igdDevice, 1), envelope + envelope, envelope + "x",
		strings.Replace(envelope, "/>", "><NewInternalClient>192.0.2.11</NewInternalClient></u:"+igdAction+">", 1),
		"<!DOCTYPE x>" + envelope, strings.Replace(envelope, igdAction, "AddPortMapping", 1),
		strings.Replace(envelope, "s:Body", "s:Header", 1),
	} {
		check(control(body), 500, "<errorCode>402</errorCode>")
	}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Host = "other.invalid" },
		func(r *http.Request) { r.RemoteAddr = "192.0.2.11:42000"; r.Header.Set("X-Forwarded-For", igdClient) },
		func(r *http.Request) { r.RemoteAddr = "invalid" },
		func(r *http.Request) { r.Header.Set("Origin", "null") },
	} {
		r := control(envelope)
		change(r)
		check(r, 403, "")
	}
	r := control(envelope)
	r.Header.Add("SOAPAction", r.Header.Get("SOAPAction"))
	check(r, 500, "<errorCode>401</errorCode>")
	r = control(envelope)
	r.Header.Set("Content-Type", "application/json")
	check(r, 415, "")
	check(control(strings.Repeat(" ", 4097)), 413, "")
	r = control(envelope)
	r.ContentLength = -1
	check(r, 413, "")
	r = control(envelope)
	r.RequestURI = "/control?method=read"
	check(r, 404, "")
}
