package monitor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestInteractiveAllowlist(t *testing.T) {
	file := filepath.Join(t.TempDir(), "targets")
	list, err := Endpoints(file)
	if err != nil || len(list) != 2 {
		t.Fatal(err)
	}
	local := list[0]
	if !(Request{"ping", local, 4}).Allowed(list) {
		t.Fatal("valid target")
	}
	for _, q := range []Request{
		{"tcp", Endpoint{Path: "local", Address: "127.0.0.1", Port: 22}, 0},
		{"ping", local, 5}, {"ping", local, -1}, {"traceroute", local, 1}, {"dns_a", local, 0},
		{"conntrack", local, 0}, {"trace", local, 0}, {"route", Endpoint{Path: "wan", Address: "127.0.0.1"}, 0},
	} {
		if q.Allowed(list) {
			t.Errorf("accepted %+v", q)
		}
	}
	for _, bad := range []string{
		`[{"address":"192.0.2.1","path":"wan","query":"-x.test"}]`,
		`[{"address":"192.0.2.1","path":"lan;id"}]`,
		`[{"address":"::ffff:127.0.0.1","path":"wan"}]`,
		`[{"address":"127.0.0.1","path":"local","extra":1}]`,
		`[{"address":"0.0.0.0","path":"lan"}]`,
	} {
		if err := os.WriteFile(file, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Endpoints(file); err == nil {
			t.Fatal("accepted invalid file")
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if RunDiagnostic(ctx, Request{"ping", local, 1}, list).State != "canceled" {
		t.Fatal("cancellation lost")
	}
}
