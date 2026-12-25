package privilegedagent

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestSerialRejectsUnsafeRequests(t *testing.T) {
	q := &SerialProbe{Port: "ttyS1", Confirmed: true}
	if !q.Valid() || !(SerialProbe{Port: "ttyS0", Confirmed: true}).Valid() {
		t.Fatal("missing port")
	}
	for _, bad := range []Request{
		{Operation: "serial-loopback"},
		{Operation: "serial-loopback", Serial: &SerialProbe{Port: "ttyS0"}},
		{Operation: "serial-list", Serial: q},
		{Operation: "serial-loopback", Serial: q, Interface: "lan"},
		{Operation: "status", Serial: q},
	} {
		if serialRequest(nil, bad).Error != "invalid_request" {
			t.Fatal("unexpected request accepted")
		}
	}
	for _, name := range []string{"", "ttyS2", "ttyS3", "/dev/ttyS1", "ttyUSB0", "ttyS1\n", "../ttyS1", "ttyS0;id"} {
		if (SerialProbe{Port: name, Confirmed: true}).Valid() {
			t.Fatal("unsafe name")
		}
	}
	for _, extra := range []string{"timeout", "baud", "size", "frame", "command", "path"} {
		if _, err := decodeRequest(strings.NewReader(`{"operation":"serial-loopback","serial":{"port":"ttyS0","confirmed":true,"` + extra + `":42}}` + "\n")); err == nil {
			t.Fatal("accepted extra field")
		}
	}
}

func TestSerialDisconnect(t *testing.T) {
	addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "probe"), Net: "unix"}
	l, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if client.CloseWrite() != nil || disconnected(server) {
		t.Fatal("half-close mistaken for cancellation")
	}
	client.Close()
	if !disconnected(server) {
		t.Fatal("disconnect not detected")
	}
}
