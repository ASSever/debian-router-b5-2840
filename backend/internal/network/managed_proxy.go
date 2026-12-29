package network

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"strings"
	"syscall"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const managedPath = "/var/lib/debian-router-agent/managed-proxy.json"
const managedProtocol = "197"
const managedUnit = `[Unit]
Description=Debian Router managed transparent Proxy
After=debian-router-agent.service network.target
ConditionPathExists=/var/lib/debian-router-agent/managed-proxy.json
StartLimitIntervalSec=0

[Service]
Type=notify
ExecStart=/opt/debian-router-b5-2840/current/router-agent transparent service run
ExecStopPost=/opt/debian-router-b5-2840/current/router-agent transparent service cleanup
Restart=on-failure
RestartSec=10s
TimeoutStartSec=45s
TimeoutStopSec=15s
KillMode=mixed
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/run
CapabilityBoundingSet=CAP_NET_ADMIN
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
TasksMax=128
MemoryMax=256M
LimitCORE=0

[Install]
WantedBy=multi-user.target
`

var errManaged = errors.New("managed_proxy_conflict")

// Local authority for an exact pair of endpoints, never a portable grant.
// Optional selectors only narrow this authority. Observations stay in memory.
type managedGrant struct {
	Policy      transparentPolicy `json:"policy"`
	Source      string            `json:"source,omitempty"`
	Domain      string            `json:"domain,omitempty"`
	Revision    string            `json:"revision,omitempty"`
	Generation  string            `json:"generation,omitempty"`
	LAN         string            `json:"lan,omitempty"`
	WAN         string            `json:"wan,omitempty"`
	Fingerprint string            `json:"fingerprint,omitempty"`
}

func decodeManaged(input io.Reader) (managedGrant, error) {
	var g managedGrant
	raw, e := io.ReadAll(io.LimitReader(input, 4097))
	if e != nil || len(raw) > 4096 || json.Unmarshal(raw, &g) != nil {
		return g, errManaged
	}
	wire, e := json.Marshal(g)
	a, b := jsontext.Value(raw), jsontext.Value(wire)
	if e != nil || a.Canonicalize() != nil || b.Canonicalize() != nil || !bytes.Equal(a, b) {
		return g, errManaged
	}
	p := g.Policy
	if p.Seconds != 0 || p.Paths != nil || p.Recovery != nil || p.Dual == nil ||
		!p.Client.Is4() || !p.Dual.Client.Is6() || p.Dual.Client.Zone() != "" ||
		g.Source != "" && !regexp.MustCompile(`^(group|device):[a-z0-9_:/.-]{1,63}$`).MatchString(g.Source) ||
		g.Domain != "" && !regexp.MustCompile(`^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+$`).MatchString(g.Domain) {
		return g, errManaged
	}
	// Verify all interpolated data even before addresses exist during boot.
	p.Seconds = 10
	if p.validate(nil, []netip.Prefix{netip.PrefixFrom(p.Client, 0), netip.PrefixFrom(p.Dual.Client, 0)}) != nil {
		return g, errManaged
	}
	return g, nil
}

func (g managedGrant) candidate() managedGrant {
	return managedGrant{Policy: g.Policy, Source: g.Source, Domain: g.Domain}
}

func readGrant() (managedGrant, error) {
	var g managedGrant
	f, e := os.OpenFile(managedPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return g, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return g, errManaged
	}
	g, e = decodeManaged(f)
	hex := regexp.MustCompile("^[a-f0-9]{64}$")
	if e != nil || !hex.MatchString(g.Revision) || !hex.MatchString(g.Fingerprint) ||
		!roles.ValidInterfaceName(g.LAN) || !roles.ValidInterfaceName(g.WAN) || g.LAN == g.WAN ||
		!regexp.MustCompile("^generation-[0-9]+$").MatchString(g.Generation) {
		return g, errManaged
	}
	return g, nil
}

func (g managedGrant) save() error {
	f, e := os.CreateTemp(recoveryDir, ".proxy-confirm-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if json.NewEncoder(f).Encode(g) != nil || f.Sync() != nil {
		f.Close()
		return errManaged
	}
	if f.Close() != nil || os.Link(f.Name(), managedPath) != nil {
		return errManaged
	}
	return syncManagedDir()
}

func syncManagedDir() error {
	dir, e := os.Open(recoveryDir)
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

func (g managedGrant) snapshot() pathpolicy.Snapshot {
	p := g.Policy
	s := pathpolicy.Snapshot{Forwarding: true, Profiles: []pathpolicy.Profile{
		{ID: p.Group, Kind: pathpolicy.Proxy, Engine: "tun", Ready: true, IPv6: true},
	}}
	for i, ends := range g.endpoints() {
		s.Rules = append(s.Rules, pathpolicy.Rule{ID: fmt.Sprintf("selected%d", i), Zone: "lan", Priority: uint16(i + 1), Protocol: "any", MAC: p.Dual.MAC, Source: ends[0], Destination: ends[1], Profile: p.Group})
	}
	return s
}

func (g managedGrant) endpoints() [2][2]string {
	p := g.Policy
	return [2][2]string{{p.Client.String(), p.Proxy.String()}, {p.Dual.Client.String(), p.Dual.Proxy.String()}}
}

func (g managedGrant) plan(a roles.Resolver) (tunPlan, managedGrant, error) {
	p := g.Policy
	p.Seconds = 10 // validate against the common bounded-policy contract only
	plan, e := prepareTun(p, a)
	if e != nil {
		return plan, g, e
	}
	binary := proxy.InstalledSingBox()
	version, e := tunRun(nil, binary, "version")
	if e != nil || !strings.HasPrefix(version, "sing-box version 1.14.4\n") || !strings.Contains(version, "with_gvisor") || !strings.Contains(version, "with_quic") {
		return plan, g, errors.New("unsupported_managed_binary")
	}
	if _, e = tunRun(plan.config, binary, "check", "-c", "/dev/stdin"); e != nil {
		return plan, g, e
	}
	s := g.snapshot()
	for _, pair := range g.endpoints() {
		for _, proto := range []string{"tcp", "udp"} {
			s.Packet = pathpolicy.Packet{Zone: "lan", MAC: p.Dual.MAC, Source: pair[0], Destination: pair[1], Protocol: proto, Port: 443}
			if d := s.Decide(); !d.Valid || d.Path != pathpolicy.Proxy || d.Target != p.Group {
				return plan, g, errManaged
			}
		}
	}
	g.LAN, g.WAN, g.Generation = a.LAN, a.WAN, plan.Generation
	g.Fingerprint = fmt.Sprintf("%x", sha256.Sum256(plan.config))
	raw, _ := json.Marshal(g)
	g.Revision = fmt.Sprintf("%x", sha256.Sum256(append(raw, plan.Revision...)))
	return plan, g, nil
}

func (g managedGrant) run(ctx context.Context, a roles.Resolver) (result error) {
	install, e := os.Open("/run/lock/debian-router-install.lock")
	if e != nil {
		return e
	}
	defer install.Close()
	if syscall.Flock(int(install.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil {
		return errManaged
	}
	if e := g.shield(); e != nil {
		return e
	}
	if e := g.cleanup(); e != nil {
		return e
	}
	plan, current, e := g.candidate().plan(a)
	if e != nil {
		return e
	}
	current.Revision = g.Revision // boot may renumber handles, never endpoints or profile
	if !reflect.DeepEqual(current, g) {
		return errors.New("managed_generation_changed")
	}
	plan.managed = &g
	plan.startupLock = install
	if e := g.claim(); e != nil {
		return e
	}
	defer func() { result = errors.Join(result, g.cleanup()) }()
	return plan.serve(ctx)
}

func managedCLI(ctx context.Context, args []string, input io.Reader, a roles.Resolver) error {
	if len(args) == 1 && args[0] == "unit" {
		_, err := fmt.Print(managedUnit)
		return err
	}
	if len(args) == 1 && args[0] == "status" {
		return managedStatus()
	}
	if len(args) == 1 && args[0] == "shield" {
		g, e := readGrant()
		if e != nil {
			return e
		}
		return g.shield()
	}
	if len(args) == 2 && args[0] == "refresh" {
		g, e := readGrant()
		if e != nil || args[1] != g.Revision {
			return errManaged
		}
		return g.refresh(input)
	}
	if len(args) == 1 && args[0] == "preview" {
		g, e := decodeManaged(input)
		if e != nil || g != g.candidate() {
			return errManaged
		}
		if _, e = os.Lstat(managedPath); !os.IsNotExist(e) {
			return errManaged
		}
		_, current, e := g.plan(a)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(current)
	}
	lock, e := os.OpenFile("/run/b5-transparent.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("transparent_busy")
	}
	g, e := readGrant()
	if len(args) == 1 && args[0] == "cleanup" {
		if os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return e
		}
		return g.cleanup()
	}
	if len(args) == 1 && args[0] == "run" {
		if e != nil {
			return e
		}
		return g.run(ctx, a)
	}
	return withInstalledNetworkLock(func() error {
		switch {
		case len(args) == 2 && args[0] == "confirm":
			candidate, err := decodeManaged(input)
			if err != nil || candidate != candidate.candidate() {
				return errManaged
			}
			if e == nil && g.Revision == args[1] && reflect.DeepEqual(g.candidate(), candidate) {
				return g.shield()
			}
			if !os.IsNotExist(e) {
				return errManaged
			}
			_, current, err := candidate.plan(a)
			if err != nil {
				return err
			}
			if current.Revision != args[1] {
				return errors.New("managed_preview_stale")
			}
			if err = current.shield(); err != nil {
				return err
			}
			if err = current.save(); err != nil {
				if _, check := os.Lstat(managedPath); os.IsNotExist(check) {
					return errors.Join(err, current.unshield())
				}
				return err
			}
			return nil
		case e != nil:
			return e
		case len(args) == 3 && args[0] == "release" && args[1] == g.Revision && args[2] == "confirm-isolated":
			if err := g.cleanup(); err != nil {
				return err
			}
			if err := g.unshield(); err != nil {
				return err
			}
			if err := os.Remove(managedPath); err != nil {
				return err
			}
			return syncManagedDir()
		}
		return errManaged
	})
}
