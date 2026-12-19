package vpn

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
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
	Stale        bool           `json:"stale"`
	HandshakeAge *int64         `json:"handshake_age_seconds"`
	RX           int64          `json:"rx"`
	TX           int64          `json:"tx"`
	Probe        string         `json:"probe"`
}
type credentials struct{ local, remote wgtypes.Key }

func parseClient(body string, sel Selection) (p ClientProfile, keys credentials, err error) {
	err = invalid
	mac, e := net.ParseMAC(sel.MAC)
	if e != nil || len(mac) != 6 || mac.String() != sel.MAC || mac[0]&1 != 0 || sel.MAC == "00:00:00:00:00:00" || !ipv4(sel.IPv4) || !global6(sel.IPv6) || (sel.Mode != "kill" && sel.Mode != "fallback") || len(body) > 4096 {
		return
	}
	fields := map[string]string{}
	allowed := map[string]int{"Address": 1, "PrivateKey": 1, "DNS": 1, "Endpoint": 2, "PublicKey": 2, "AllowedIPs": 2, "PersistentKeepalive": 2}
	section := 0
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if section == 0 && line == "[Interface]" {
			section = 1
			continue
		}
		if section == 1 && line == "[Peer]" {
			section = 2
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || section == 0 || allowed[k] != section || fields[k] != "" || v == "" {
			return
		}
		fields[k] = v
	}
	if len(fields) != len(allowed) {
		return
	}
	keys.local, e = privateKey(fields["PrivateKey"])
	if e != nil || !validKey(fields["PublicKey"]) {
		return
	}
	keys.remote, _ = wgtypes.ParseKey(fields["PublicKey"])
	if keys.local.PublicKey() == keys.remote {
		return
	}
	p.Selected = sel
	p.Keepalive, e = strconv.Atoi(fields["PersistentKeepalive"])
	if e != nil || p.Keepalive < 10 || p.Keepalive > 120 {
		return
	}
	p.Endpoint, e = netip.ParseAddrPort(fields["Endpoint"])
	if e != nil || !ipv4(p.Endpoint.Addr()) || p.Endpoint.Port() == 0 {
		return
	}
	p.DNS, e = netip.ParseAddr(fields["DNS"])
	if e != nil || !ipv4(p.DNS) || p.DNS == p.Endpoint.Addr() || p.DNS == sel.IPv4 {
		return
	}
	parsePair := func(v string) (netip.Prefix, netip.Prefix) {
		a, b, _ := strings.Cut(v, ",")
		x, _ := netip.ParsePrefix(strings.TrimSpace(a))
		y, _ := netip.ParsePrefix(strings.TrimSpace(b))
		if x.Addr().Is6() {
			return y, x
		}
		return x, y
	}
	a, b := parsePair(fields["Address"])
	p.Tunnel4, p.Tunnel6 = a.Addr(), b.Addr()
	if a.Bits() != 32 || b.Bits() != 128 || !ipv4(p.Tunnel4) || !global6(p.Tunnel6) || p.Tunnel4 == p.DNS || p.Tunnel4 == p.Endpoint.Addr() || p.Tunnel4 == sel.IPv4 || p.Tunnel6 == sel.IPv6 {
		return
	}
	a, b = parsePair(fields["AllowedIPs"])
	if a.String() != "0.0.0.0/0" || b.String() != "::/0" {
		return
	}
	p.Allowed = "0.0.0.0/0, ::/0"
	return p, keys, nil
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
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || fi.Size() > 65536 {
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
	if r.Action == "client-import" {
		if st.Active || r.Selection == nil || r != (Request{Action: r.Action, Revision: r.Revision, Config: r.Config, Selection: r.Selection}) {
			return nil, invalid
		}
		p, _, e := parseClient(r.Config, *r.Selection)
		if e != nil {
			return nil, e
		}
		next := clientState{Profile: p, Config: r.Config, Previous: c.Revision, Revision: fmt.Sprintf("%x", []byte(rand.Text())[:16])}
		data, e := json.Marshal(next)
		if e != nil || os.MkdirAll(clientRoot, 0700) != nil || writeClosed(filepath.Join(clientRoot, next.Revision), data) != nil {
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
