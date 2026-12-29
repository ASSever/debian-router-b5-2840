// Package vpn implements the fixed, opt-in WireGuard profiles of the router.
package vpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"github.com/skip2/go-qrcode"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const root = "/var/lib/debian-router-agent/vpn"
const serverName = "b5wgs"
const edge = "debian_router_edge"

type Server struct {
	Address  netip.Prefix   `json:"address"`
	Endpoint netip.AddrPort `json:"endpoint"`
}
type Peer struct {
	Name    string       `json:"name"`
	Allowed netip.Prefix `json:"allowed_ip"`
	Zone    string       `json:"zone"`
	Target  netip.Addr   `json:"target"`
	Public  string       `json:"public_key,omitempty"`
}
type Request struct {
	ConfirmDirect bool       `json:"confirm_direct,omitempty"`
	Action        string     `json:"action"`
	Config        string     `json:"config,omitempty"`
	Selection     *Selection `json:"selection,omitempty"`
	Revision      string     `json:"revision,omitempty"`
	Server        *Server    `json:"server,omitempty"`
	Peer          *Peer      `json:"peer,omitempty"`
	Name          string     `json:"name,omitempty"`
	Secret        string     `json:"private_key,omitempty"`
	Confirm       bool       `json:"confirm_secret,omitempty"`
	PSKAction     string     `json:"psk_action,omitempty"`
	PSK           string     `json:"preshared_key,omitempty"`
	Resolver      string     `json:"resolver,omitempty"`
}
type state struct {
	Revision string
	Previous string
	Server   *Server
	Key      string
	Peers    []Peer
	Secrets  map[string]string
}
type Stats struct {
	Name       string `json:"name"`
	Address    string `json:"allowed_ip"`
	Zone       string `json:"zone"`
	Target     string `json:"target"`
	Exportable bool   `json:"exportable"`
	Handshake  int64  `json:"handshake_unix"`
	RX         int64  `json:"rx"`
	TX         int64  `json:"tx"`
}
type Status struct {
	Revision string  `json:"revision"`
	Server   *Server `json:"server,omitempty"`
	Active   bool    `json:"active"`
	Stale    bool    `json:"stale"`
	Kernel   bool    `json:"kernel"`
	Tools    bool    `json:"wireguard_tools"`
	Peers    []Stats `json:"peers"`
}

var invalid = errors.New("invalid_vpn_request")
var conflict = errors.New("vpn_conflict")
var stale = errors.New("vpn_stale")
var id = regexp.MustCompile("^[a-f0-9]{32}$")
var nameRE = regexp.MustCompile("^[a-z][a-z0-9-]{0,23}$")

func ipv4(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && a.As4()[0] != 0 && a.As4()[0] < 224
}
func (s Server) valid() bool {
	a := s.Address.Addr()
	return ipv4(a) && a.IsPrivate() && s.Address.Bits() == 24 && a.As4()[3] == 1 && ipv4(s.Endpoint.Addr()) && !s.Address.Contains(s.Endpoint.Addr()) && s.Endpoint.Port() >= 1024
}
func validKey(key string) bool {
	k, err := wgtypes.ParseKey(key)
	return err == nil && k != (wgtypes.Key{}) && k.String() == key
}
func privateKey(raw string) (wgtypes.Key, error) {
	if raw == "" {
		return wgtypes.GeneratePrivateKey()
	}
	if !validKey(raw) {
		return wgtypes.Key{}, invalid
	}
	k, _ := wgtypes.ParseKey(raw)
	if k[0]&7 != 0 || k[31]&192 != 64 {
		return wgtypes.Key{}, invalid
	}
	return k, nil
}
func (s state) validate() error {
	if s.Server == nil || !s.Server.valid() || !validKey(s.Key) || len(s.Peers) > 32 {
		return invalid
	}
	server, _ := wgtypes.ParseKey(s.Key)
	for i, p := range s.Peers {
		a := p.Allowed.Addr()
		if !nameRE.MatchString(p.Name) || !validKey(p.Public) || p.Public == server.PublicKey().String() || !s.Server.Address.Contains(a) || p.Allowed.Bits() != 32 || a.As4()[3] < 2 || a.As4()[3] == 255 ||
			!ipv4(p.Target) || s.Server.Address.Contains(p.Target) || p.Target == s.Server.Endpoint.Addr() || (p.Zone != "lan" && p.Zone != "wan") {
			return invalid
		}
		if key, ok := s.Secrets[p.Name]; ok {
			k, err := wgtypes.ParseKey(key)
			if err != nil || k.PublicKey().String() != p.Public {
				return invalid
			}
		}
		for _, other := range s.Peers[:i] {
			if p.Name == other.Name || p.Allowed.Overlaps(other.Allowed) || p.Public == other.Public {
				return invalid
			}
		}
	}
	return nil
}

// Store immutable generations outside the ordinary backup allowlist. Rollback
// moves only the pointer and never destroys or prints a retired private key.
func load(dir, rev string) (state, error) {
	if rev == "initial" {
		return state{Revision: rev, Secrets: map[string]string{}}, nil
	}
	if !id.MatchString(rev) {
		return state{}, stale
	}
	var s state
	path := filepath.Join(dir, rev)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 65536 {
		return s, stale
	}
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &s) != nil || s.Revision != rev || s.Secrets == nil || s.validate() != nil {
		return s, stale
	}
	return s, nil
}
func current(dir string) (state, error) {
	rev, err := os.Readlink(filepath.Join(dir, "active"))
	if os.IsNotExist(err) {
		return load(dir, "initial")
	}
	if err != nil {
		return state{}, stale
	}
	return load(dir, rev)
}
func writeClosed(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}
func publish(dir, rev string) error {
	if !id.MatchString(rev) && rev != "initial" {
		return stale
	}
	tmp := filepath.Join(dir, fmt.Sprintf("next-%x", rand.Text()))
	if err := os.Symlink(rev, tmp); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Rename(tmp, filepath.Join(dir, "active")); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func stage(dir string, s *state) error {
	s.Previous = s.Revision
	s.Revision = fmt.Sprintf("%x", []byte(rand.Text())[:16])
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return writeClosed(filepath.Join(dir, s.Revision), data)
}

func (s *state) edit(r Request) error {
	if r.Confirm {
		return invalid
	}
	switch r.Action {
	case "configure":
		if r.Server == nil || r.Peer != nil || r.Name != "" || s.Server != nil {
			return invalid
		}
		k, err := privateKey(r.Secret)
		if err != nil {
			return invalid
		}
		s.Server, s.Key = r.Server, k.String()
	case "add":
		if s.Server == nil || r.Peer == nil || r.Server != nil || r.Name != "" {
			return invalid
		}
		p := *r.Peer
		if p.Public == "" {
			k, err := privateKey(r.Secret)
			if err != nil {
				return invalid
			}
			p.Public = k.PublicKey().String()
			s.Secrets[p.Name] = k.String()
		} else if r.Secret != "" {
			return invalid
		}
		s.Peers = append(s.Peers, p)
	case "revoke":
		if r.Peer != nil || r.Server != nil || r.Secret != "" || !nameRE.MatchString(r.Name) {
			return invalid
		}
		for i, p := range s.Peers {
			if p.Name == r.Name {
				s.Peers = append(s.Peers[:i], s.Peers[i+1:]...)
				delete(s.Secrets, p.Name)
				return s.validate()
			}
		}
		return invalid
	default:
		return invalid
	}
	return s.validate()
}
func (s state) export(name string, qr bool) ([]byte, error) {
	for _, p := range s.Peers {
		if p.Name != name || s.Secrets[name] == "" {
			continue
		}
		key, _ := wgtypes.ParseKey(s.Key)
		text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s/32\nPersistentKeepalive = 25\n", s.Secrets[name], p.Allowed, key.PublicKey(), s.Server.Endpoint, p.Target)
		if qr {
			return qrcode.Encode(text, qrcode.Medium, 480)
		}
		return []byte(text), nil
	}
	return nil, invalid
}

func Decode(input io.Reader) (Request, error) {
	var r Request
	raw, err := io.ReadAll(io.LimitReader(input, 8193))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err != nil || len(raw) > 8192 || dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF || !strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
		return Request{}, invalid
	}
	return r, nil
}
func Run(input io.Reader, out io.Writer, a roles.Resolver) error {
	if os.Geteuid() != 0 {
		return errors.New("root_required")
	}
	r, err := Decode(input)
	if err != nil {
		return invalid
	}
	if r.Action == "export" || r.Action == "qr" {
		fmt.Fprintln(os.Stderr, "Warning: secret WireGuard client credentials. Use only a protected destination.")
	}
	data, err := Execute(r, a)
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	return err
}
func Execute(r Request, a roles.Resolver) ([]byte, error) {
	if r.Action == "client-check" {
		return checkClient(r)
	}
	lock, err := installLock()
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	return executeLocked(context.Background(), r, a)
}

func installLock() (*os.File, error) {
	lock, err := os.OpenFile("/run/lock/debian-router-install.lock", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, stale
	}
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		lock.Close()
		return nil, errors.New("vpn_busy")
	}
	return lock, nil
}

func executeLocked(ctx context.Context, r Request, a roles.Resolver) ([]byte, error) {
	// Freeze generation and activation changes while a boot grant exists.
	// Reads, explicit stops and probes never grant permission to start.
	switch r.Action {
	case "status", "client-status", "export", "qr", "client-probe", "disable", "client-disable", "client-fallback":
	default:
		if StartupPending() {
			return nil, conflict
		}
	}
	if strings.HasPrefix(r.Action, "client-") {
		return executeClient(ctx, r, a)
	}
	if r.Config != "" || r.Selection != nil || r.PSKAction != "" || r.PSK != "" || r.Resolver != "" || r.ConfirmDirect {
		return nil, invalid
	}
	s, err := current(root)
	if err != nil {
		return nil, err
	}
	status := s.status()
	if r == (Request{Action: "status"}) {
		return json.Marshal(status)
	}
	if r.Revision != status.Revision {
		return nil, conflict
	}
	if r.Action == "export" || r.Action == "qr" {
		if !r.Confirm || r.Peer != nil || r.Server != nil || r.Secret != "" || status.Stale {
			return nil, invalid
		}
		return s.export(r.Name, r.Action == "qr")
	}
	simple := r == (Request{Action: r.Action, Revision: r.Revision})
	if status.Stale && r.Action != "disable" {
		return nil, stale
	}
	switch r.Action {
	case "enable", "disable":
		if !simple || s.Server == nil {
			return nil, invalid
		}
		if r.Action == "disable" {
			if err = cancelAuto("server"); err != nil {
				return nil, err
			}
		}
		if r.Action == "enable" && !status.Active {
			if err = s.start(ctx, a); err != nil {
				return nil, err
			}
		} else if r.Action == "disable" && (status.Active || status.Stale) {
			if err = s.stop(); err != nil {
				return nil, err
			}
		}
	case "rollback":
		if !simple || status.Active || s.Previous == "" {
			return nil, invalid
		}
		if _, err = load(root, s.Previous); err != nil {
			return nil, err
		}
		if err = publish(root, s.Previous); err != nil {
			return nil, err
		}
	default:
		next, err := load(root, s.Revision)
		if err != nil {
			return nil, err
		}
		if err = next.edit(r); err != nil {
			return nil, err
		}
		if status.Active {
			if err = next.checkTargets(a); err != nil {
				return nil, err
			}
		}
		if err = stage(root, &next); err != nil {
			return nil, err
		}
		if status.Active {
			if err = s.stop(); err != nil {
				return nil, err
			}
			if err = next.start(ctx, a); err != nil {
				if s.start(context.Background(), a) != nil {
					return nil, errors.New("vpn_restore_failed")
				}
				return nil, err
			}
		}
		if err = publish(root, next.Revision); err != nil {
			if status.Active {
				if next.stop() != nil || s.start(context.Background(), a) != nil {
					return nil, errors.New("vpn_restore_failed")
				}
			}
			if publish(root, s.Revision) != nil {
				return nil, errors.New("vpn_restore_failed")
			}
			return nil, stale
		}
	}
	after, err := current(root)
	if err != nil {
		return nil, err
	}
	actual := after.status()
	if actual.Stale || actual.Active != (r.Action == "enable" || status.Active && r.Action != "disable") {
		return nil, stale
	}
	return json.Marshal(actual)
}

func available() (bool, bool) {
	_, tool := exec.LookPath("wg")
	_, built := os.Stat("/sys/module/wireguard")
	if built == nil {
		return true, tool == nil
	}
	_, err := command(nil, "/usr/sbin/modinfo", "-F", "filename", "wireguard")
	return err == nil, tool == nil
}
