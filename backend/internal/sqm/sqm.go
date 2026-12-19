// Package sqm owns temporary IFBs and a pair of redirects, never the WAN root.
package sqm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const Unit = "debian-router-sqm.service"
const Dir = "/run/debian-router-sqm"
const stateFile = Dir + "/state.json"
const tc = "/usr/sbin/tc"
const ip = "/usr/sbin/ip"

type Profile struct {
	Clients  []Client `json:"clients,omitempty"`
	Mode     string   `json:"mode"`
	Up       int      `json:"up_kbit"`
	Down     int      `json:"down_kbit"`
	Overhead int      `json:"overhead"`
}
type Change struct {
	Revision string   `json:"revision"`
	Profile  *Profile `json:"profile"`
}

func (p Profile) Valid() bool {
	return p.validClients() && (p.Mode == "cake" || p.Mode == "fq_codel") && p.Up >= 256 && p.Up <= 2500000 && p.Down >= 256 && p.Down <= 2500000 && p.Overhead >= 0 && p.Overhead <= 128
}
func (c Change) Valid() bool {
	_, err := hex.DecodeString(c.Revision)
	return err == nil && len(c.Revision) == 64 && (c.Profile == nil || c.Profile.Valid())
}

type Status struct {
	LAN              string   `json:"lan,omitempty"`
	ClientsAvailable bool     `json:"clients_available"`
	Device           string   `json:"device"`
	Revision         string   `json:"revision"`
	Profile          *Profile `json:"profile,omitempty"`
	Cake             bool     `json:"cake"`
	FQ               bool     `json:"fq_codel"`
	Available        bool     `json:"available"`
	Active           bool     `json:"active"`
	BusyCPU          *int     `json:"peak_cpu_percent"`
}

type state struct {
	Device   string
	Index    int
	Token    string
	Profile  Profile
	Attached bool
}

func load() (*state, error) {
	data, err := os.ReadFile(stateFile)
	if os.IsNotExist(err) {
		return nil, nil
	}
	var s state
	if err != nil || json.Unmarshal(data, &s) != nil || s.Token == "" || !s.Profile.Valid() || !roles.ValidInterfaceName(s.Device) {
		return nil, errors.New("invalid SQM state")
	}
	return &s, nil
}
func (s state) save() error {
	b, _ := json.Marshal(s)
	if err := os.WriteFile(stateFile+".new", b, 0600); err != nil {
		return err
	}
	return os.Rename(stateFile+".new", stateFile)
}

func command(file string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, file, args...).Output()
}
func run(file string, args ...string) error {
	_, err := command(file, args...)
	if err != nil {
		return fmt.Errorf("%s %s failed: %w", file, args[0], err)
	}
	return nil
}
func query(target any, file string, args ...string) bool {
	data, err := command(file, append([]string{"-j"}, args...)...)
	return err == nil && json.Unmarshal(data, target) == nil
}

type queue struct {
	Parent  string
	Kind    string
	Handle  string
	Options struct {
		Default   string
		Bandwidth int64
		Overhead  int
	}
}

func occupied(dev string) bool {
	var qs []queue
	if !query(&qs, tc, "qdisc", "show", "dev", dev) || len(qs) == 0 {
		return true
	}
	for _, q := range qs {
		if q.Kind == "ingress" || q.Kind == "clsact" || q.Handle != "0:" {
			return true
		}
	}
	for _, name := range []string{"b5sqmu", "b5sqmd"} {
		if _, err := net.InterfaceByName(name); err == nil {
			return true
		}
	}
	return false
}

func modules(names ...string) bool {
	for _, name := range names {
		if run("/usr/sbin/modprobe", "-n", name) != nil {
			return false
		}
	}
	return true
}

func Inspect(dev, lan string) (Status, error) {
	var out Status
	if !roles.ValidInterfaceName(dev) {
		return out, errors.New("invalid WAN")
	}
	current, err := load()
	if err != nil {
		return out, err
	}
	link, _ := net.InterfaceByName(dev)
	index := 0
	if link != nil {
		index = link.Index
	}
	out.Device = dev
	lanIndex := 0
	if roles.ValidInterfaceName(lan) && dev != lan {
		if local, err := net.InterfaceByName(lan); err == nil {
			lanIndex = local.Index
			out.LAN = lan
		}
	}
	b, _ := json.Marshal(current)
	out.Revision = fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(b, "/%s/%d/%s/%d", dev, index, lan, lanIndex)))
	common := modules("ifb", "sch_ingress", "cls_matchall", "act_mirred")
	out.Cake = common && modules("sch_cake")
	out.FQ = common && modules("sch_htb", "sch_fq_codel")
	if current != nil {
		out.Profile = &current.Profile
		if len(current.Profile.Clients) > 0 {
			dev, index = lan, lanIndex
		}
		out.Active = current.Device == dev && current.Index == index && current.ready()
	} else {
		out.Available = index != 0 && (out.Cake || out.FQ) && !occupied(dev)
		out.ClientsAvailable = out.Available && out.FQ && lanIndex != 0 && modules("cls_flower") && !occupied(lan)
	}
	out.BusyCPU = sample()
	return out, nil
}

func start(dev string, p Profile) (*state, error) {
	if !p.Valid() || !roles.ValidInterfaceName(dev) || occupied(dev) {
		return nil, errors.New("SQM unavailable")
	}
	link, err := net.InterfaceByName(dev)
	if err != nil {
		return nil, err
	}
	var id [12]byte
	rand.Read(id[:])
	s := &state{Device: dev, Index: link.Index, Profile: p, Token: "b5-sqm-" + hex.EncodeToString(id[:])}
	if err = s.save(); err != nil {
		return nil, err
	}
	if err = s.install(); err != nil {
		_ = s.cleanup()
		return nil, err
	}
	if !s.ready() {
		_ = Cleanup()
		return nil, errors.New("SQM readback failed")
	}
	return s, nil
}

func (s *state) install() error {
	for i, d := range sides {
		if err := run(ip, "link", "add", "dev", d.ifb, "type", "ifb"); err != nil {
			return err
		}
		if err := run(ip, "link", "set", "dev", d.ifb, "alias", s.Token, "up"); err != nil {
			_ = run(ip, "link", "del", "dev", d.ifb)
			return err
		}
		if err := s.shape(i, d.ifb); err != nil {
			return err
		}
	}
	if err := run(tc, "qdisc", "add", "dev", s.Device, "clsact"); err != nil {
		return err
	}
	s.Attached = true
	if err := s.save(); err != nil {
		return err
	}
	for i, d := range sides {
		if err := run(tc, "filter", "add", "dev", s.Device, s.hook(i), "protocol", "all", "pref", "41140", "handle", "1", "matchall", "action", "mirred", "egress", "redirect", "dev", d.ifb); err != nil {
			return err
		}
	}
	return nil
}

var sides = []struct{ ifb, hook string }{{"b5sqmu", "egress"}, {"b5sqmd", "ingress"}}

func (s state) shape(i int, dev string) error {
	p := s.Profile
	rate := strconv.Itoa([]int{p.Up, p.Down}[i]) + "kbit"
	overhead := strconv.Itoa(p.Overhead)
	root := []string{"qdisc", "add", "dev", dev, "root", "handle", "b500:"}
	if p.Mode == "cake" {
		args := append(root, "cake", "bandwidth", rate, "overhead", overhead, "besteffort")
		if i == 1 {
			args = append(args, "ingress")
		}
		return run(tc, args...)
	}
	if err := run(tc, append(root, "htb", "default", "10")...); err != nil {
		return err
	}
	if len(p.Clients) > 0 {
		return p.shapeClients(i, dev)
	}
	if err := run(tc, "class", "add", "dev", dev, "parent", "b500:", "classid", "b500:10", "htb", "rate", rate, "overhead", overhead); err != nil {
		return err
	}
	return run(tc, "qdisc", "add", "dev", dev, "parent", "b500:10", "handle", "b510:", "fq_codel")
}

func sample() *int {
	read := func() map[string][2]uint64 {
		b, _ := os.ReadFile("/proc/stat")
		out := map[string][2]uint64{}
		for _, l := range strings.Split(string(b), "\n") {
			fields := strings.Fields(l)
			if len(fields) < 9 || !strings.HasPrefix(fields[0], "cpu") || fields[0] == "cpu" {
				continue
			}
			var total, idle uint64
			for i, x := range fields[1:9] {
				n, _ := strconv.ParseUint(x, 10, 64)
				total += n
				if i == 3 || i == 4 {
					idle += n
				}
			}
			out[fields[0]] = [2]uint64{total, idle}
		}
		return out
	}
	a := read()
	time.Sleep(250 * time.Millisecond)
	peak := -1
	for cpu, b := range read() {
		if v, ok := a[cpu]; ok && b[0] > v[0] && b[1] >= v[1] {
			peak = max(peak, 100-int(100*(b[1]-v[1])/(b[0]-v[0])))
		}
	}
	if peak < 0 {
		return nil
	}
	return &peak
}
