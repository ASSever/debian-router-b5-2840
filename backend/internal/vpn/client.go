package vpn

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const clientRoot = "/var/lib/debian-router-agent/vpn-client"
const clientName = "b5wgc"
const clientTable = "b5_vpn_client"
const clientID = "24160"

type Selection struct {
	IPv4 netip.Addr `json:"ipv4"`
	IPv6 netip.Addr `json:"ipv6"`
	MAC  string     `json:"mac"`
	Mode string     `json:"mode"`
}
type ClientProfile struct {
	Selected  Selection      `json:"selected"`
	Tunnel4   netip.Addr     `json:"tunnel4"`
	Tunnel6   netip.Addr     `json:"tunnel6"`
	Endpoint  netip.AddrPort `json:"endpoint"`
	DNS       netip.Addr     `json:"dns"`
	Keepalive int            `json:"keepalive"`
	Allowed   string         `json:"allowed_ips"`
}
type clientState struct {
	Revision, Previous, Config string
	Profile                    ClientProfile
}
type ClientStatus struct {
	guard        clientGuard
	KillSwitch   string         `json:"kill_switch"`
	Revision     string         `json:"revision"`
	Profile      *ClientProfile `json:"profile,omitempty"`
	Active       bool           `json:"active"`
	PSKSet       bool           `json:"preshared_key_set"`
	Stale        bool           `json:"stale"`
	HandshakeAge *int64         `json:"handshake_age_seconds"`
	RX           int64          `json:"rx"`
	TX           int64          `json:"tx"`
	Probe        string         `json:"probe"`
	Resolver     netip.Addr     `json:"resolver"`
	DNSSource    string         `json:"dns_source"`
	IPv6Policy   string         `json:"ipv6_policy"`
}

func global6(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && a.IsGlobalUnicast()
}

func loadClient(rev string) (clientState, error) {
	if rev == "initial" {
		return clientState{Revision: rev}, nil
	}
	var c clientState
	if !id.MatchString(rev) {
		return c, stale
	}
	path := filepath.Join(clientRoot, rev)
	fi, e := os.Lstat(path)
	if e != nil || !privateClientFile(fi) || !privateClientDir(clientRoot) {
		return c, stale
	}
	data, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(data, &c) != nil || c.Revision != rev {
		return c, stale
	}
	p, _, e := parseClient(c.Config, c.Profile.Selected)
	if e != nil || p != c.Profile {
		return c, stale
	}
	return c, nil
}
func currentClient() (clientState, error) {
	if _, err := os.Lstat(clientRoot); !os.IsNotExist(err) && !privateClientDir(clientRoot) {
		return clientState{}, stale
	}
	rev, e := os.Readlink(filepath.Join(clientRoot, "active"))
	if os.IsNotExist(e) {
		return loadClient("initial")
	}
	if e != nil {
		return clientState{}, stale
	}
	return loadClient(rev)
}
func (c clientState) tag() string { return clientTable + "_" + c.Revision }

func executeClient(ctx context.Context, r Request, a roles.Resolver) ([]byte, error) {
	if r.Action != "client-status" {
		lock, err := lockGuard(true)
		if err != nil {
			return nil, err
		}
		defer lock.Close()
	}
	c, e := currentClient()
	if e != nil {
		return nil, e
	}
	st := c.status(a)
	if r == (Request{Action: "client-status"}) {
		return json.Marshal(st)
	}
	if st.Revision != r.Revision {
		return nil, conflict
	}
	if st.KillSwitch == "unknown" || st.Stale && r.Action != "client-disable" {
		return nil, stale
	}
	if r.Action == "client-import" || r.Action == "client-edit" {
		if st.Active {
			return nil, invalid
		}
		// The live revision above includes the guard owner. The editor works
		// on the underlying immutable generation only.
		r.Revision = c.Revision
		next, err := c.replacement(r)
		if err != nil {
			return nil, err
		}
		if st.guard.present() && next.Profile.Selected != c.Profile.Selected {
			return nil, conflict
		}
		if r.Action == "client-edit" && next.Profile == c.Profile && next.Config == c.Config {
			return json.Marshal(st)
		}
		next.Revision = fmt.Sprintf("%x", []byte(rand.Text())[:16])
		data, e := json.Marshal(next)
		if e != nil || os.MkdirAll(clientRoot, 0700) != nil || !privateClientDir(clientRoot) || writeClosed(filepath.Join(clientRoot, next.Revision), data) != nil {
			return nil, stale
		}
		if e = publish(clientRoot, next.Revision); e != nil {
			return nil, e
		}
	} else {
		expected := Request{Action: r.Action, Revision: r.Revision}
		if r.Action == "client-enable" {
			expected.Resolver = r.Resolver
		}
		if r.Action == "client-unprotect" || r.Action == "client-fallback" {
			expected.ConfirmDirect = true
		}
		if r != expected || c.Config == "" {
			return nil, invalid
		}
		switch r.Action {
		case "client-enable":
			if !st.Active {
				e = c.start(ctx, a, r.Resolver)
			} else if r.Resolver != "" && (st.DNSSource != "selected" || r.Resolver != st.Resolver.String()) {
				return nil, conflict
			}
		case "client-protect":
			if st.Active || c.Profile.Selected.Mode != "kill" {
				return nil, conflict
			}
			if !st.guard.present() {
				if e = c.checkScope(a); e == nil {
					_, e = c.setGuard(a, st.guard, 0)
				}
			}
		case "client-unprotect":
			if st.Active || !st.guard.present() || st.guard.index != 0 {
				return nil, conflict
			}
			e = (bootPolicy{a.LAN, c.Profile.Selected}).release(st.guard)
		case "client-disable":
			if e = cancelAuto("client"); e != nil {
				return nil, e
			}
			if st.Active || st.Stale {
				e = c.stop(a)
			}
		case "client-rollback":
			if st.Active {
				return nil, conflict
			}
			var old clientState
			if old, e = loadClient(c.Previous); e == nil {
				if st.guard.present() && old.Profile.Selected != c.Profile.Selected {
					return nil, conflict
				}
				e = publish(clientRoot, c.Previous)
			}
		case "client-probe", "client-fallback":
			if !st.Active {
				return nil, conflict
			}
			if !st.Resolver.IsValid() {
				if r.Action == "client-fallback" {
					return nil, conflict
				}
				st.Probe = "not_configured"
				return json.Marshal(st)
			}
			ok := probeDNS(c.Profile.Tunnel4, st.Resolver)
			if r.Action == "client-probe" {
				st = c.status(a)
				st.Probe = "failed"
				if ok && st.Active {
					st.Probe = "ok"
				}
				return json.Marshal(st)
			}
			if ok || c.Profile.Selected.Mode != "fallback" {
				return nil, conflict
			}
			if e = cancelAuto("client"); e != nil {
				return nil, e
			}
			e = c.stop(a)
		default:
			return nil, invalid
		}
		if e != nil {
			return nil, e
		}
	}
	c, e = currentClient()
	if e != nil {
		return nil, e
	}
	st = c.status(a)
	if st.Stale || st.Active != (r.Action == "client-enable") ||
		r.Action == "client-unprotect" && st.guard.present() ||
		r.Action == "client-protect" && !st.guard.present() {
		return nil, stale
	}
	return json.Marshal(st)
}
