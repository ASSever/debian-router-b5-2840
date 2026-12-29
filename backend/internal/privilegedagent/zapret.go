package privilegedagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const zapUnit = "debian-router-zapret.service"
const zapRoot = "/etc/debian-router-b5-2840/zapret"
const zapConfig = "/opt/debian-router-b5-2840/current/zapret-config.sh"

type ZapretChange struct {
	Revision   string   `json:"revision"`
	Profile    string   `json:"profile,omitempty"`
	Exceptions []string `json:"exceptions,omitempty"`
	Clear      bool     `json:"clear,omitempty"`
}

type ZapretStatus struct {
	Revision   string   `json:"revision"`
	Profile    string   `json:"profile"`
	Exceptions []string `json:"exceptions"`
	LAN        string   `json:"lan"`
	WAN        string   `json:"wan"`
	Compatible bool     `json:"compatible"`
	Active     bool     `json:"active"`
	Enabled    bool     `json:"enabled"`
	Queued     bool     `json:"queued"`
	Packets    uint64   `json:"packets"`
}

func validZapHosts(hosts []string) bool {
	if len(hosts) > 128 {
		return false
	}
	total := 0
	seen := map[string]bool{}
	for _, host := range hosts {
		name := strings.TrimPrefix(host, "^")
		total += len(host) + 1
		if _, err := netip.ParseAddr(name); err == nil || len(name) > 253 || !restoreZapretHost.MatchString(host) || seen[host] || total > 8192 {
			return false
		}
		seen[host] = true
	}
	return true
}

var zapRevision = regexp.MustCompile("^[0-9a-f]{64}$")

func ValidZapret(op string, c *ZapretChange) bool {
	if op == "zapret-status" {
		return c == nil
	}
	if c == nil || !zapRevision.MatchString(c.Revision) {
		return false
	}
	switch op {
	case "zapret-enable", "zapret-disable":
		return c.Profile == "" && c.Exceptions == nil && !c.Clear
	case "zapret-profile":
		return (c.Profile == "alt11" || c.Profile == "alt11-tcp") && c.Exceptions == nil && !c.Clear
	case "zapret-exceptions":
		return c.Profile == "" && ((c.Clear && c.Exceptions == nil) || (!c.Clear && len(c.Exceptions) > 0 && validZapHosts(c.Exceptions)))
	}
	return false
}

func validZapRequest(r Request) bool {
	op, c := r.Operation, r.Zapret
	r.Operation, r.Zapret = "", nil
	return r == (Request{}) && ValidZapret(op, c)
}

func zapError(code string) Response { return Response{Error: "zapret_" + code} }

// Only the short-lived worker can inspect nft or update the dedicated config directory.
func handleZapret(r Request) Response {
	if !validZapRequest(r) {
		return zapError("invalid")
	}
	exe, err := os.Executable()
	if err != nil {
		return zapError("unavailable")
	}
	args := []string{"--system", "--quiet", "--wait", "--pipe", "--collect", "-p", "Type=exec", "-p", "RuntimeMaxSec=45s", "-p", "NoNewPrivileges=yes", "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes", "-p", "PrivateTmp=yes", "-p", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6"}
	if r.Operation == "zapret-profile" || r.Operation == "zapret-exceptions" {
		args = append(args, "-p", "ConfigurationDirectory=debian-router-b5-2840/zapret", "-p", "ConfigurationDirectoryMode=0710", "-p", "CapabilityBoundingSet=CAP_NET_ADMIN CAP_CHOWN CAP_FOWNER")
	} else {
		args = append(args, "-p", "CapabilityBoundingSet=CAP_NET_ADMIN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 19*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", append(args, "--", exe, "zapret-worker")...)
	data, _ := json.Marshal(r)
	cmd.Stdin = bytes.NewReader(append(data, '\n'))
	out, err := cmd.Output()
	var reply Response
	if err != nil || json.Unmarshal(out, &reply) != nil {
		return zapError("unavailable")
	}
	return reply
}

func ZapretWorker(input io.Reader, output io.Writer, assignment roles.Resolver) error {
	if os.Geteuid() != 0 {
		return errors.New("root_required")
	}
	r, err := decodeRequest(input)
	if err != nil || !validZapRequest(r) {
		return errors.New("invalid_request")
	}
	lock, err := os.OpenFile("/run/lock/debian-router-install.lock", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("zapret_lock_unavailable")
	}
	defer lock.Close()
	reply := zapError("busy")
	mode := syscall.LOCK_EX
	if r.Operation == "zapret-status" {
		mode = syscall.LOCK_SH
	}
	if syscall.Flock(int(lock.Fd()), mode|syscall.LOCK_NB) == nil {
		reply = manageZapret(r, assignment, lock)
	}
	return json.NewEncoder(output).Encode(reply)
}

func zapRead(program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, program, args...).Output()
	return strings.TrimSpace(string(out)), err
}

// nft text rendering differs across releases. Read the queue and its own counter together.
func zapPackets(raw string, a roles.Resolver) (uint64, bool) {
	type expr struct {
		Match *struct {
			Left  struct{ Meta struct{ Key string } }
			Right json.RawMessage
		}
		Queue *struct {
			Num   int
			Flags string
		}
		Counter *struct{ Packets uint64 }
	}
	var table struct {
		Nftables []struct {
			Rule *struct {
				Chain string
				Expr  []expr
			}
		}
	}
	if json.Unmarshal([]byte(raw), &table) != nil {
		return 0, false
	}
	var packets uint64
	pair, found := false, false
	for _, entry := range table.Nftables {
		rule := entry.Rule
		if rule == nil {
			continue
		}
		in, out := false, false
		var count *uint64
		for _, x := range rule.Expr {
			if x.Match != nil {
				var name string
				if json.Unmarshal(x.Match.Right, &name) == nil {
					switch x.Match.Left.Meta.Key {
					case "iifname":
						in = name == a.LAN
					case "oifname":
						out = name == a.WAN
					}
				}
			}
			if x.Counter != nil {
				count = &x.Counter.Packets
			}
			if x.Queue != nil {
				if found || rule.Chain != "process_forwarded" || !out || x.Queue.Num != 62232 || x.Queue.Flags != "bypass" || count == nil {
					return 0, false
				}
				packets, found = *count, true
			}
		}
		if rule.Chain == "mark_forwarded" && in && out {
			pair = true
		}
	}
	return packets, pair && found
}

func zapGeneration(a roles.Resolver) (ZapretStatus, string, error) {
	s := ZapretStatus{LAN: a.LAN, WAN: a.WAN, Profile: "alt11", Exceptions: []string{}}
	invalid := errors.New("zapret_state")
	link := filepath.Join(zapRoot, "current")
	gen, err := os.Readlink(link)
	if err == nil {
		if filepath.Dir(gen) != zapRoot || !zapretBackupGeneration.MatchString(filepath.Base(gen)) {
			return s, "", invalid
		}
		raw, e := os.ReadFile(filepath.Join(gen, "profile"))
		if e != nil {
			return s, "", invalid
		}
		hosts, e := os.ReadFile(filepath.Join(gen, "exclude-hosts.txt"))
		if e != nil || validateZapretRestore(raw, hosts) != nil {
			return s, "", invalid
		}
		s.Profile = strings.TrimSpace(string(raw))
		s.Exceptions = append(s.Exceptions, strings.Fields(string(hosts))...)
		if !validZapHosts(s.Exceptions) {
			return s, "", invalid
		}
	} else if !os.IsNotExist(err) {
		return s, "", invalid
	}
	return s, gen, nil
}

func readZapret(a roles.Resolver) (ZapretStatus, error) {
	s, gen, err := zapGeneration(a)
	if err != nil {
		return s, err
	}
	invalid := errors.New("zapret_state")
	props, e := zapRead("/usr/bin/systemctl", "show", zapUnit, "-p", "Environment", "-p", "ActiveState", "-p", "UnitFileState", "-p", "LoadState")
	if e != nil {
		return s, invalid
	}
	state := map[string]string{}
	for _, line := range strings.Split(props, "\n") {
		k, v, _ := strings.Cut(line, "=")
		state[k] = v
	}
	if state["LoadState"] != "loaded" || !slices.Contains([]string{"enabled", "disabled"}, state["UnitFileState"]) || !slices.Contains([]string{"active", "inactive", "failed"}, state["ActiveState"]) {
		return s, invalid
	}
	s.Active = state["ActiveState"] == "active"
	s.Enabled = state["UnitFileState"] == "enabled"
	env := strings.Fields(state["Environment"])
	tables, e := zapRead("/usr/sbin/nft", "list", "tables")
	if e != nil {
		return s, invalid
	}
	has := slices.Contains(strings.Split(tables, "\n"), "table inet b5_zapret")
	if has {
		rules, e := zapRead("/usr/sbin/nft", "-j", "list", "table", "inet", "b5_zapret")
		packets, owned := zapPackets(rules, a)
		if e != nil || !owned {
			return s, invalid
		}
		s.Packets = packets
	}
	queues, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	if err != nil && !os.IsNotExist(err) {
		return s, invalid
	}
	for _, line := range strings.Split(string(queues), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == "62232" {
			s.Queued = true
		}
	}
	wan, e := zapRead("/usr/sbin/nft", "list", "set", "inet", "debian_router_edge", "wan_devices")
	routes, routeErr := zapRead("/usr/sbin/ip", "-4", "route", "show", "table", "24224", "default")
	// The forwarded route alone says nothing about locally generated packets.
	generated, genErr := zapRead("/usr/sbin/ip", "-4", "route", "get", "198.51.100.11", "mark", "0x40000000")
	s.Compatible = genErr == nil && strings.Contains(generated, " dev "+a.WAN+" ") && routeErr == nil && strings.Contains(routes, " dev "+a.WAN+" ") && e == nil && strings.Contains(wan, `"`+a.WAN+`"`) && slices.Contains(env, "ZAPRET_LAN_IF="+a.LAN) && slices.Contains(env, "ZAPRET_WAN_IF="+a.WAN) && s.Active == has && s.Active == s.Queued && !strings.Contains(tables, "b5_transparent")
	for _, dev := range []string{a.WAN, a.LAN} {
		carrier, err := os.ReadFile(filepath.Join("/sys/class/net", dev, "carrier"))
		if err != nil || string(carrier) != "1\n" || dev == a.Management {
			s.Compatible = false
		}
	}
	version := s
	version.Packets = 0
	raw, _ := json.Marshal(version)
	s.Revision = fmt.Sprintf("%x", sha256.Sum256(append(raw, gen...)))
	return s, nil
}

func zapCtl(action string) error {
	return exec.Command("/usr/bin/systemctl", action, zapUnit).Run()
}

func applyZapProfile(s ZapretStatus, lock *os.File) error {
	f, err := os.CreateTemp("", "zapret-hosts-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(strings.Join(s.Exceptions, "\n") + "\n")
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return errors.New("host_file")
	}
	cmd := exec.Command(zapConfig, "apply", s.Profile, f.Name())
	cmd.ExtraFiles = []*os.File{lock}
	cmd.Env = append(os.Environ(), "B5_ZAPRET_LOCK_FD=3")
	return cmd.Run()
}

func manageZapret(r Request, a roles.Resolver, lock *os.File) Response {
	before, err := readZapret(a)
	if err != nil {
		return zapError("unavailable")
	}
	if r.Operation == "zapret-status" {
		return Response{ZapretStatus: &before}
	}
	c := r.Zapret
	if c.Revision != before.Revision {
		return zapError("changed")
	}
	if !before.Compatible && r.Operation != "zapret-disable" {
		return zapError("incompatible")
	}
	want := before
	switch r.Operation {
	case "zapret-enable":
		want.Enabled, want.Active = true, true
		if !before.Active {
			if _, err := zapRead(filepath.Join(filepath.Dir(zapConfig), "zapret-nft.sh"), "check", a.LAN, a.WAN); err != nil {
				return zapError("incompatible")
			}
			err = zapCtl("start")
		}
		if err == nil && !before.Enabled {
			err = zapCtl("enable")
		}
	case "zapret-disable":
		want.Enabled, want.Active = false, false
		if before.Active {
			err = zapCtl("stop")
		}
		if err == nil && before.Enabled {
			err = zapCtl("disable")
		}
	case "zapret-profile", "zapret-exceptions":
		if c.Profile != "" {
			want.Profile = c.Profile
		} else {
			want.Exceptions = c.Exceptions
		}
		if want.Profile != before.Profile || !slices.Equal(want.Exceptions, before.Exceptions) {
			err = applyZapProfile(want, lock)
		}
	}
	after, readErr := readZapret(a)
	if err == nil && readErr == nil && after.Active == want.Active && after.Enabled == want.Enabled && after.Queued == want.Active && after.Profile == want.Profile && slices.Equal(after.Exceptions, want.Exceptions) {
		return Response{ZapretStatus: &after}
	}
	// The profile script restores its previous link on a failed restart.
	if r.Operation == "zapret-enable" || r.Operation == "zapret-disable" {
		if before.Active {
			_ = zapCtl("start")
		} else {
			_ = zapCtl("stop")
		}
		if before.Enabled {
			_ = zapCtl("enable")
		} else {
			_ = zapCtl("disable")
		}
	}
	restored, e := readZapret(a)
	if e == nil && restored.Revision == before.Revision {
		return zapError("rolled_back")
	}
	return zapError("rollback_failed")
}
