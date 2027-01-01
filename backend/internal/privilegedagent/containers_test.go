package privilegedagent

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContainerListenerIsolation(t *testing.T) {
	local := `LISTEN 0 4096 127.0.0.1:9443 0.0.0.0:* portainer`
	for _, tc := range []struct{ input, ui, tcp string }{
		{"", "absent", "absent"},
		{local, "local", "absent"},
		{local + "\nLISTEN 0 32 127.0.0.1:8000 0.0.0.0:* other", "review", "absent"},
		{"LISTEN 0 32 127.0.0.1:8000 0.0.0.0:* portainer\n" + local, "local", "absent"},
		{"LISTEN 0 32 127.0.0.1:8000 0.0.0.0:* portainer", "review", "absent"},
		{strings.Replace(local, "portainer", "other", 1), "review", "absent"},
		{strings.Replace(local, "127.0.0.1", "0.0.0.0", 1), "review", "absent"},
		{local + "\nLISTEN 0 32 [::]:9443 [::]:*", "review", "absent"},
		{"LISTEN 0 32 [::]:9000 [::]:*\n" + local, "review", "absent"},
		{local + "\nLISTEN 0 32 127.0.0.1:2376 0.0.0.0:*", "local", "review"},
		{"invalid", "unavailable", "unavailable"},
	} {
		if u, d := listenerStates(tc.input, func(s string) bool { return s == "portainer" }); u != tc.ui || d != tc.tcp {
			t.Errorf("%q got %s %s", tc.input, u, d)
		}
	}
}

func TestContainerProfileAndSocket(t *testing.T) {
	d := t.TempDir()
	cfg, sock := filepath.Join(d, "daemon.json"), filepath.Join(d, "sock")
	if profileState(cfg) != "absent" || socketState(sock) != "absent" {
		t.Fatal("expected absent")
	}
	if err := os.WriteFile(cfg, []byte(daemonProfile), 0600); err != nil {
		t.Fatal(err)
	}
	if profileState(cfg) != "project" {
		t.Fatal("project profile not recognized")
	}
	if err := os.WriteFile(cfg, []byte(strings.Replace(daemonProfile, "false", "true ", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if profileState(cfg) != "review" {
		t.Fatal("foreign profile accepted")
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for mode, want := range map[os.FileMode]string{0660: "present", 0666: "review"} {
		if err := os.Chmod(sock, mode); err != nil || socketState(sock) != want {
			t.Fatal("socket permissions")
		}
	}
}
