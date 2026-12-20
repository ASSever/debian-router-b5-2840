package wifiap

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func inside(args ...string) (string, error) {
	return command(ip, append([]string{"netns", "exec", ns}, args...)...)
}

func owned() bool {
	b, e := os.ReadFile(root + "/netns")
	if e != nil {
		return false
	}
	id, e := command("/usr/bin/stat", "-Lc", "%d:%i", "/run/netns/"+ns)
	return e == nil && id == string(b)
}

func ready(s state) bool {
	if !owned() {
		return false
	}
	status, e := inside("/usr/sbin/hostapd_cli", "-p", root+"/ctrl", "-i", s.Interface, "status")
	if e != nil || !strings.HasPrefix(status, "state=ENABLED\n") || !strings.Contains("\n"+status+"\n", fmt.Sprintf("\nchannel=%d\n", s.Channel)) {
		return false
	}
	actual, e := inside(iw, "dev", s.Interface, "info")
	if e != nil || !strings.Contains(actual, "type AP") {
		return false
	}
	sockets, e := inside("/usr/bin/ss", "-Hlun")
	return e == nil && strings.Contains(sockets, ":67 ") && strings.Contains(sockets, "192.168.117.1:53 ")
}

// The supervisor never attaches the AP to a host bridge. Only the idle PHY
// moves. No host routing, DNS, firewall or networkd profiles are written.
func worker() error {
	s, e := readState()
	if e != nil {
		return e
	}
	if _, e = check(s.Profile); e != nil {
		return e
	}
	if _, e = command(ip, "netns", "add", ns); e != nil {
		return e
	}
	id, e := command("/usr/bin/stat", "-Lc", "%d:%i", "/run/netns/"+ns)
	if e != nil {
		return e
	}
	if e = os.WriteFile(root+"/netns", []byte(id), 0600); e != nil {
		return e
	}
	for _, a := range [][]string{
		{"/usr/sbin/sysctl", "-qw", "net.ipv4.ip_forward=0", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1"},
		{ip, "link", "set", "lo", "up"},
		{ip, "link", "add", "br-guest", "type", "bridge", "stp_state", "0"},
		{ip, "addr", "add", "192.168.117.1/24", "dev", "br-guest"},
		{ip, "link", "set", "br-guest", "up"},
	} {
		if _, e = inside(a...); e != nil {
			return e
		}
	}
	if _, e = check(s.Profile); e != nil {
		return e
	}
	if _, e = command(iw, "phy", s.PHY, "set", "netns", "name", ns); e != nil {
		return errors.New("radio_namespace_unsupported")
	}
	if !moved(s) {
		return errors.New("radio_move_failed")
	}
	// Keep the hostapd credential in a private tmpfs directory. Both daemons
	// inherit null output, and their service group is stopped as a whole.
	children := make(chan error, 2)
	spawn := func(args ...string) error {
		cmd := exec.Command(ip, append([]string{"netns", "exec", ns}, args...)...)
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
		if err := cmd.Start(); err != nil {
			return errors.New("ap_daemon_failed")
		}
		go func() { children <- cmd.Wait() }()
		return nil
	}
	if e = spawn(dnsmasq, "--keep-in-foreground", "--conf-file=/dev/null", "--no-hosts", "--no-resolv", "--local=/#/", "--host-record=ap.home.arpa,192.168.117.1", "--bind-interfaces", "--except-interface=lo", "--interface=br-guest", "--dhcp-authoritative", "--dhcp-range=192.168.117.50,192.168.117.200,1h", "--dhcp-option=3", "--dhcp-option=6,192.168.117.1", "--dhcp-leasefile="+root+"/leases", "--pid-file="+root+"/dns.pid", "--log-facility=-"); e != nil {
		return e
	}
	if e = spawn(hostapd, configFile); e != nil {
		return e
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	misses := 0
	for {
		select {
		case <-children:
			return errors.New("ap_daemon_stopped")
		case <-tick.C:
			if ready(s) {
				misses = 0
			} else {
				misses++
			}
			if misses >= 3 {
				return errors.New("ap_health_failed")
			}
		}
	}
}

func moved(s state) bool {
	a, e := inside("/usr/bin/readlink", "-f", "/sys/class/net/"+s.Interface+"/phy80211")
	return e == nil && filepath.Base(a) == s.PHY
}

// ExecStopPost runs after the complete cgroup has stopped, including on
// SIGKILL or a failed startup. Preserve ownership evidence on restore errors.
func cleanup() error {
	s, e := readState()
	if e != nil {
		return e
	}
	if e = os.Remove(configFile); e != nil && !os.IsNotExist(e) {
		return e
	}
	if _, e = os.Stat(root + "/netns"); e == nil {
		if !owned() {
			return errors.New("namespace_owner_changed")
		}
		if moved(s) {
			if _, e = inside(ip, "link", "set", s.Interface, "down"); e != nil {
				return e
			}
			if _, e = inside(ip, "link", "set", s.Interface, "nomaster"); e != nil {
				return e
			}
			if _, e = inside(iw, "dev", s.Interface, "set", "type", "managed"); e != nil {
				return e
			}
			if _, e = inside(iw, "phy", s.PHY, "set", "netns", "1"); e != nil {
				return e
			}
		}
		path, e := filepath.EvalSymlinks("/sys/class/net/" + s.Interface + "/phy80211")
		if e != nil || filepath.Base(path) != s.PHY {
			return errors.New("verify_radio_restore")
		}
		if _, e = command(ip, "netns", "del", ns); e != nil {
			return e
		}
	}
	return os.RemoveAll(root)
}
