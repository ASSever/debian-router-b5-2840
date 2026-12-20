// Package wifiap manages a single opt-in radio in a private guest network.
package wifiap

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	iw      = "/usr/sbin/iw"
	ip      = "/usr/sbin/ip"
	ctl     = "/usr/bin/systemctl"
	hostapd = "/usr/sbin/hostapd"
	dnsmasq = "/usr/sbin/dnsmasq"
)

var (
	nameRE      = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$")
	phyRE       = regexp.MustCompile("^phy[0-9]+$")
	frequencyRE = regexp.MustCompile(`^\* ([0-9]+)(?:\.0)? MHz \[([0-9]+)\] \([-0-9.]+ dBm\)$`)
)

type Radio struct {
	Interface    string
	PHY          string
	Driver       string
	Country      string
	Mode         string
	AP           bool
	CCMP         bool
	SAE          bool
	Combinations []string
	Channels     []int
	Management   bool
	Reason       string
	Revision     string
}

func command(program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	b, err := cmd.Output()
	if err != nil {
		return "", errors.New(filepath.Base(program) + " failed")
	}
	return strings.TrimSpace(string(b)), nil
}

// Use only explicitly available, non-DFS 20 MHz channels. 6 GHz needs a
// separate operating class and must not alias a 2.4 GHz channel number.
func capabilities(raw string) Radio {
	var r Radio
	combos := false
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		switch {
		case s == "valid interface combinations:":
			combos = true
		case combos && (strings.HasPrefix(s, "* #{") || strings.HasPrefix(s, "total ") || strings.HasPrefix(s, "#{")):
			r.Combinations = append(r.Combinations, s)
		default:
			combos = false
		}
		switch {
		case s == "* AP":
			r.AP = true
		case strings.HasPrefix(s, "* CCMP-128 "):
			r.CCMP = true
		case strings.Contains(s, "supports SAE with AUTHENTICATE"):
			r.SAE = true
		}
		m := frequencyRE.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		mhz, _ := strconv.Atoi(m[1])
		ch, _ := strconv.Atoi(m[2])
		if (ch >= 1 && ch <= 13 && mhz == 2407+5*ch) || (ch >= 36 && ch <= 165 && mhz == 5000+5*ch && (ch%4 == 0 || ch >= 149 && ch%4 == 1)) {
			r.Channels = append(r.Channels, ch)
		}
	}
	return r
}

// A P2P device can share the PHY without an entry under device/net.
func soleRadio(raw, phy, name string) bool {
	inPHY := false
	count := 0
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "phy#") {
			inPHY = strings.Replace(s, "#", "", 1) == phy
		} else if inPHY && strings.HasPrefix(s, "Interface ") {
			if s != "Interface "+name {
				return false
			}
			count++
		} else if inPHY && strings.Contains(s, "non-netdev") {
			return false
		}
	}
	return count == 1
}

func inspect(name string) (Radio, error) {
	if !nameRE.MatchString(name) {
		return Radio{}, errors.New("invalid interface")
	}
	r := Radio{Interface: name}
	dir := "/sys/class/net/" + name
	path, err := filepath.EvalSymlinks(dir + "/phy80211")
	if err != nil || !phyRE.MatchString(filepath.Base(path)) {
		r.Reason = "wireless_device_missing"
		return r, nil
	}
	phy := filepath.Base(path)
	info, err := command(iw, "phy", phy, "info")
	if err != nil {
		r.Reason = "iw_unavailable"
		return r, nil
	}
	r = capabilities(info)
	r.PHY = phy
	r.Interface = name
	driver, err := filepath.EvalSymlinks(dir + "/device/driver")
	if err != nil {
		return r, errors.New("unknown radio driver")
	}
	r.Driver = filepath.Base(driver)
	reg, err := command(iw, "reg", "get")
	if err != nil {
		return r, err
	}
	for _, l := range strings.Split(reg, "\n") {
		if strings.HasPrefix(l, "country ") {
			r.Country = strings.TrimSuffix(strings.Fields(l)[1], ":")
			break
		}
	}
	dev, err := command(iw, "dev", name, "info")
	if err != nil {
		return r, err
	}
	for _, l := range strings.Split(dev, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "type ") {
			r.Mode = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "type "))
		}
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return r, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return r, err
	}
	siblings, err := os.ReadDir(dir + "/phy80211/device/net")
	if err != nil {
		return r, err
	}
	devices, err := command(iw, "dev")
	if err != nil {
		return r, err
	}
	assigned := roles.Active()
	r.Management = name == assigned.Management
	switch {
	case !r.AP || !r.CCMP:
		r.Reason = "unsupported_radio"
	case len(r.Channels) == 0:
		r.Reason = "no_permitted_channel"
	case name == assigned.LAN || assigned.IsWAN(name):
		r.Reason = "reserved_interface"
	case !soleRadio(devices, phy, name) || r.Mode != "managed" || len(siblings) != 1 || siblings[0].Name() != name || iface.Flags&net.FlagUp != 0 || len(addrs) != 0:
		r.Reason = "radio_busy"
	default:
		if _, err := os.Lstat(dir + "/master"); !os.IsNotExist(err) {
			r.Reason = "radio_enslaved"
		}
	}
	for _, p := range []string{ip, hostapd, dnsmasq, "/usr/sbin/hostapd_cli"} {
		if st, e := os.Stat(p); r.Reason == "" && (e != nil || !st.Mode().IsRegular() || st.Mode()&0111 == 0) {
			r.Reason = "missing_" + filepath.Base(p)
		}
	}
	data, _ := json.Marshal(r)
	r.Revision = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%s/%s", data, iface.Index, iface.HardwareAddr, reg))))
	return r, nil
}

type Profile struct {
	Interface, Revision, SSID, Security string
	Channel                             int
	Wired                               bool
}

func (p Profile) validate(r Radio) error {
	if r.Reason != "" {
		return errors.New(r.Reason)
	}
	if p.Interface != r.Interface || r.Revision == "" || p.Revision != r.Revision {
		return errors.New("radio_changed")
	}
	if r.Management && !p.Wired {
		return errors.New("management_radio_protected")
	}
	if !slices.Contains(r.Channels, p.Channel) {
		return errors.New("channel_not_permitted")
	}
	if p.Security != "wpa2" && p.Security != "wpa3" {
		return errors.New("unsupported_security")
	}
	if p.Security == "wpa3" && !r.SAE {
		return errors.New("sae_unavailable")
	}
	if len(p.SSID) < 1 || len(p.SSID) > 32 || strings.TrimSpace(p.SSID) != p.SSID || !printable(p.SSID) {
		return errors.New("invalid_ssid")
	}
	return nil
}

func printable(s string) bool {
	for _, c := range []byte(s) {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}
