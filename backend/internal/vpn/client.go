package vpn

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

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
	Revision     string         `json:"revision"`
	Profile      *ClientProfile `json:"profile,omitempty"`
	Active       bool           `json:"active"`
	PSKSet       bool           `json:"preshared_key_set"`
	Stale        bool           `json:"stale"`
	HandshakeAge *int64         `json:"handshake_age_seconds"`
	RX           int64          `json:"rx"`
	TX           int64          `json:"tx"`
	Probe        string         `json:"probe"`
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

func executeClient(r Request, a roles.Resolver) ([]byte, error) {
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
	if st.Stale && r.Action != "client-disable" {
		return nil, stale
	}
	if r.Action == "client-import" || r.Action == "client-edit" {
		if st.Active {
			return nil, invalid
		}
		next, err := c.replacement(r)
		if err != nil {
			return nil, err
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
		if r != (Request{Action: r.Action, Revision: r.Revision}) || c.Config == "" {
			return nil, invalid
		}
		switch r.Action {
		case "client-enable":
			if !st.Active {
				e = c.start(a)
			}
		case "client-disable":
			if st.Active || st.Stale {
				e = c.stop(a)
			}
		case "client-rollback":
			if st.Active {
				return nil, conflict
			}
			if _, e = loadClient(c.Previous); e == nil {
				e = publish(clientRoot, c.Previous)
			}
		case "client-probe", "client-fallback":
			if !st.Active {
				return nil, conflict
			}
			ok := c.probe()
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
	if st.Stale || st.Active != (r.Action == "client-enable") {
		return nil, stale
	}
	return json.Marshal(st)
}

// Query the configured resolver directly through the source-specific rule.
// A handshake alone says nothing about reachability of the tunnel DNS.
func (c clientState) probe() bool {
	p := c.Profile
	conn, e := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.Tunnel4, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.DNS, 53)))
	if e != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	q := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	rand.Read(q[:2])
	if _, e = conn.Write(q); e != nil {
		return false
	}
	var b [2048]byte
	n, e := conn.Read(b[:])
	return e == nil && n >= 17 && b[0] == q[0] && b[1] == q[1] && b[2]&0x82 == 0x80 && b[3]&15 == 0 && b[4] == 0 && b[5] == 1 && string(b[12:17]) == string(q[12:])
}
