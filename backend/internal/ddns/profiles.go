package ddns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const Initial = "00000000000000000000000000000000"

var keyPattern = regexp.MustCompile("^[a-f0-9]{32}$")

type Profile struct {
	Config
	ID       string `json:"id"`
	Type     string `json:"type"`
	Provider string `json:"provider"`
	Device   string `json:"device"`
	Enabled  bool   `json:"enabled"`
}

type Secret struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type Change struct {
	Revision    string  `json:"revision"`
	Profile     Profile `json:"profile"`
	Credentials *Secret `json:"credentials,omitempty"`
	Delete      bool    `json:"delete"`
}

type Row struct {
	Profile
	Configured bool   `json:"configured"`
	Status     Status `json:"status"`
}

type Panel struct {
	Revision string `json:"revision"`
	Rows     []Row  `json:"rows"`
	Manual   bool   `json:"manual"`
	Error    string `json:"error,omitempty"`
}

func Empty() Panel { return Panel{Revision: Initial, Rows: []Row{}} }

func endpoint(raw string, provider bool) bool {
	if len(raw) > 260 || !safeHTTPS(raw) {
		return false
	}
	u, _ := url.Parse(raw)
	if u.Host != u.Hostname() || u.RawPath != "" || strings.Contains(raw, "#") {
		return false
	}
	if provider && u.Path != "/nic/update" || !provider && u.Path != "" && u.Path != "/" && u.Path != "/ip" {
		return false
	}
	if a, err := netip.ParseAddr(u.Host); err == nil {
		return public(a)
	}
	parts := strings.Split(u.Host, ".")
	if len(parts) < 2 || len(u.Host) > 253 {
		return false
	}
	for _, part := range parts {
		if !recordLabel.MatchString(part) {
			return false
		}
	}
	return true
}

func (p Profile) valid() bool {
	cfg, err := validateConfig(p.Config)
	if err != nil || cfg != p.Config || !recordLabel.MatchString(p.ID) || !interfaceName.MatchString(p.Device) || p.Device == "lo" || p.Interface != "" && p.Interface != p.Device {
		return false
	}
	if !endpoint(p.Endpoint, true) || p.AddressURL != "" && !endpoint(p.AddressURL, false) {
		return false
	}
	switch p.Provider {
	case "dyndns2":
		return p.Type == "A" && p.IntervalSeconds >= 300
	case "dual":
		return (p.Type == "A" || p.Type == "AAAA") && p.IntervalSeconds >= 60
	}
	return false
}

func (c Change) Valid() bool {
	if !keyPattern.MatchString(c.Revision) {
		return false
	}
	if c.Delete {
		return c.Credentials == nil && recordLabel.MatchString(c.Profile.ID) && c.Profile == (Profile{ID: c.Profile.ID})
	}
	if !c.Profile.valid() {
		return false
	}
	if s := c.Credentials; s != nil {
		return len(s.Username) > 0 && len(s.Username) <= 128 && len(s.Password) > 0 && len(s.Password) <= 512 && !strings.ContainsAny(s.Username, ":\r\n\x00") && !strings.ContainsAny(s.Password, "\r\n\x00")
	}
	return true
}

func retryAfter(raw string, now time.Time) time.Time {
	limit := now.Add(24 * time.Hour)
	if n, err := strconv.ParseUint(raw, 10, 32); err == nil {
		return minTime(now.Add(time.Duration(n)*time.Second), limit)
	}
	t, _ := http.ParseTime(raw)
	return minTime(t, limit)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

var restricted = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("2002::/16"),
}

func public(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Is4In6() || a.Zone() != "" {
		return false
	}
	for _, p := range restricted {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Resolve and connect on the selected interface. Dial the checked IP, keeping TLS verification on the original hostname.
func profileUpdater(p Profile, s Secret) *updater {
	u := newUpdater(p.Config, Credentials{s.Username, s.Password})
	u.profile = &p
	d := net.Dialer{Timeout: 5 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
		var e error
		if err := raw.Control(func(fd uintptr) { e = unix.BindToDevice(int(fd), p.Device) }); err != nil {
			return err
		}
		return e
	}}
	resolver := net.Resolver{PreferGo: true, Dial: d.DialContext}
	transport := u.client.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || port != "443" {
			return nil, errors.New("invalid endpoint")
		}
		ips, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, a := range ips {
			a = a.Unmap()
			if !public(a) {
				continue
			}
			conn, e := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
			if e == nil {
				return conn, nil
			}
		}
		return nil, errors.New("endpoint unavailable")
	}
	return u
}
