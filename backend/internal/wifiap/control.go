package wifiap

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"golang.org/x/term"
)

const (
	unit       = "debian-router-wifi-ap.service"
	root       = "/run/debian-router-wifi-ap"
	ns         = "b5-wifi-guest"
	configFile = root + "/hostapd.conf"
	stateFile  = root + "/state.json"
)

type state struct {
	Profile
	PHY string
}

func Run(args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("wifi-ap requires root")
	}
	switch {
	case len(args) == 2 && args[0] == "inspect":
		r, e := inspect(args[1])
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(r)
	case len(args) == 1 && args[0] == "status":
		if _, e := os.Stat(stateFile); os.IsNotExist(e) {
			fmt.Println("disabled")
			return nil
		}
		s, e := readState()
		if e != nil {
			return e
		}
		if !active() || !ready(s) {
			return errors.New("not_ready")
		}
		return json.NewEncoder(os.Stdout).Encode(s)
	case len(args) == 1 && args[0] == "stop":
		return stop()
	case len(args) == 1 && args[0] == "worker" && os.Getenv("INVOCATION_ID") != "":
		return worker()
	case len(args) == 1 && args[0] == "cleanup" && os.Getenv("SERVICE_RESULT") != "":
		return cleanup()
	case (len(args) == 6 || len(args) == 7 && args[6] == "--wired-management") && args[0] == "start":
		ch, e := strconv.Atoi(args[5])
		if e != nil {
			return errors.New("invalid_channel")
		}
		return start(Profile{Interface: args[1], Revision: args[2], SSID: args[3], Security: args[4], Channel: ch, Wired: len(args) == 7})
	default:
		return errors.New("wifi-ap inspect IFACE | start IFACE REVISION SSID wpa2|wpa3 CHANNEL [--wired-management] | status | stop")
	}
}

func readState() (state, error) {
	var s state
	b, e := os.ReadFile(stateFile)
	if e != nil || json.Unmarshal(b, &s) != nil || !nameRE.MatchString(s.Interface) || !phyRE.MatchString(s.PHY) {
		return s, errors.New("invalid_ap_state")
	}
	return s, nil
}

func active() bool {
	_, e := command(ctl, "is-active", unit)
	return e == nil
}

// For an idle management radio require a live SSH path through the wired LAN.
// The administrator must also verify a fresh independent login before detaching.
func wiredSession() bool {
	lan := roles.Active().LAN
	if link, e := os.Stat("/sys/class/net/" + lan + "/device"); e != nil || !link.IsDir() {
		return false
	}
	if _, e := os.Stat("/sys/class/net/" + lan + "/phy80211"); !os.IsNotExist(e) {
		return false
	}
	iface, e := net.InterfaceByName(lan)
	if e != nil || iface.Flags&net.FlagRunning == 0 {
		return false
	}
	addrs, e := iface.Addrs()
	if e != nil {
		return false
	}
	lines, e := command("/usr/bin/ss", "-4Htn", "state", "established", "( sport = :22 )")
	if e != nil {
		return false
	}
	for _, line := range strings.Split(lines, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local, _, e := net.SplitHostPort(f[2])
		if e != nil {
			continue
		}
		remote, _, e := net.SplitHostPort(f[3])
		if e != nil {
			continue
		}
		direct := false
		for _, addr := range addrs {
			subnet, ok := addr.(*net.IPNet)
			if ok && subnet.IP.Equal(net.ParseIP(local)) && subnet.Contains(net.ParseIP(remote)) {
				direct = true
				break
			}
		}
		if !direct {
			continue
		}
		route, e := command(ip, "-4", "route", "get", remote, "from", local)
		if e == nil && strings.Contains(route+" ", " dev "+lan+" ") && !strings.Contains(route, " via ") {
			return true
		}
	}
	return false
}

func check(p Profile) (Radio, error) {
	r, e := inspect(p.Interface)
	if e != nil {
		return r, e
	}
	if e = p.validate(r); e != nil {
		return r, e
	}
	if r.Management && !wiredSession() {
		return r, errors.New("independent_lan_ssh_required")
	}
	return r, nil
}

func readSecret() ([]byte, error) {
	if term.IsTerminal(0) {
		fmt.Fprint(os.Stderr, "Wi-Fi passphrase: ")
		b, e := term.ReadPassword(0)
		fmt.Fprintln(os.Stderr)
		return b, e
	}
	// A protected pipe or descriptor is supported for unattended use.
	line, prefix, e := bufio.NewReaderSize(os.Stdin, 128).ReadLine()
	if e != nil || prefix {
		return nil, errors.New("passphrase_input_failed")
	}
	return line, nil
}

func render(p Profile, key []byte) (string, error) {
	pass := string(key)
	if len(pass) < 12 || len(pass) > 63 || !printable(pass) || strings.TrimSpace(pass) != pass || strings.ContainsAny(pass, "|\\") {
		return "", errors.New("invalid_passphrase")
	}
	mode := "g"
	if p.Channel > 14 {
		mode = "a"
	}
	cfg := fmt.Sprintf("interface=%s\ndriver=nl80211\nbridge=br-guest\nctrl_interface=%s/ctrl\nssid2=%x\nhw_mode=%s\nchannel=%d\nap_isolate=1\nwpa=2\nrsn_pairwise=CCMP\nwps_state=0\nlogger_syslog=0\nlogger_stdout=0\n", p.Interface, root, p.SSID, mode, p.Channel)
	switch p.Security {
	case "wpa2":
		return cfg + "wpa_key_mgmt=WPA-PSK\nieee80211w=1\nwpa_passphrase=" + pass + "\n", nil
	case "wpa3":
		return cfg + "wpa_key_mgmt=SAE\nieee80211w=2\nsae_password=" + pass + "\n", nil
	default:
		return "", errors.New("unsupported_security")
	}
}

func start(p Profile) error {
	if _, e := check(p); e != nil {
		return e
	}
	key, e := readSecret()
	if e != nil {
		return errors.New("passphrase_input_failed")
	}
	defer clear(key)
	cfg, e := render(p, key)
	if e != nil {
		return e
	}
	exe, e := os.Executable()
	if e != nil || strings.ContainsAny(exe, " \t\n%$") {
		return errors.New("invalid_agent_path")
	}
	if e = os.Mkdir(root, 0700); e != nil {
		return errors.New("ap_in_use_or_recovery_required")
	}
	launched := false
	defer func() {
		if !launched {
			os.Remove(configFile)
			os.Remove(stateFile)
			os.Remove(root)
		}
	}()
	r, e := check(p)
	if e != nil {
		return e
	}
	if _, e = os.Lstat("/run/netns/" + ns); !os.IsNotExist(e) {
		return errors.New("namespace_conflict")
	}
	if v, e := command(ctl, "show", "-P", "LoadState", unit); e != nil || v != "not-found" {
		return errors.New("unit_conflict")
	}
	s := state{p, r.PHY}
	b, _ := json.Marshal(s)
	if e = os.WriteFile(configFile, []byte(cfg), 0600); e != nil {
		return e
	}
	if e = os.WriteFile(stateFile, b, 0600); e != nil {
		return e
	}
	// Never pass a credential in argv, the unit environment or the journal.
	_, e = command("/usr/bin/systemd-run", "--quiet", "--collect", "--unit="+unit, "--service-type=exec", "-p", "LimitCORE=0", "-p", "UMask=0077", "-p", "KillMode=control-group", "-p", "TimeoutStopSec=30s", "-p", "ExecStopPost="+exe+" wifi-ap cleanup", "--", exe, "wifi-ap", "worker")
	launched = true
	if e != nil {
		if v, err := command(ctl, "show", "-P", "LoadState", unit); err == nil && v == "not-found" {
			launched = false
		}
		return errors.New("ap_service_launch_failed")
	}
	for i := 0; i < 60; i++ {
		if !active() {
			break
		}
		if ready(s) {
			fmt.Println("ready")
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	if e = stop(); e != nil {
		return e
	}
	return errors.New("ap_start_failed")
}

func stop() error {
	if _, e := os.Lstat(stateFile); os.IsNotExist(e) {
		return nil
	}
	if _, e := readState(); e != nil {
		return e
	}
	if v, e := command(ctl, "show", "-P", "FragmentPath", unit); e != nil || filepath.Dir(v) != "/run/systemd/transient" {
		return errors.New("ap_unit_not_owned")
	}
	if _, e := command(ctl, "stop", "--no-block", unit); e != nil {
		return e
	}
	for i := 0; i < 140; i++ {
		if _, e := os.Lstat(root); os.IsNotExist(e) {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("ap_recovery_required")
}
