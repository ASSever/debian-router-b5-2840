package privilegedagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const zapPathState = "/var/lib/debian-router-agent/zapret-path.json"
const zapAssets = "/opt/debian-router-b5-2840/current/zapret-assets"
const zapScript = "/opt/debian-router-b5-2840/current/zapret-alt11.sh"
const nfqBinary = zapAssets + "/bin/nfqws"
const nfqDigest = "f34615964d7321650197cd69d3f7cbfdaabe8118b5a0d57c6e41dccdff658999"

var errZapPath = errors.New("zapret_path_conflict")

// This grant authorizes only the original rule and immutable profile
// generation on this installation. It contains no copy of the exception list.
type zapBinding struct {
	Rule       pathpolicy.Rule `json:"rule"`
	Profile    string          `json:"profile"`
	Generation string          `json:"generation,omitempty"`
	Revision   string          `json:"revision,omitempty"`
}

func (b zapBinding) candidate() zapBinding { return zapBinding{Rule: b.Rule, Profile: b.Profile} }

func (b zapBinding) valid() bool {
	r := b.Rule
	if (b.Profile != "alt11" && b.Profile != "alt11-tcp") || r.Protocol != "any" || r.Port != 0 || r.Profile != b.Profile {
		return false
	}
	s := pathpolicy.Snapshot{Forwarding: true, Rules: []pathpolicy.Rule{r}, Profiles: []pathpolicy.Profile{{ID: b.Profile, Kind: pathpolicy.Assisted, Engine: b.Profile, Ready: true}}}
	for proto, port := range map[string]uint16{"tcp": 443, "udp": 19302} {
		s.Packet = pathpolicy.Packet{Zone: "lan", MAC: r.MAC, Source: r.Source, Destination: r.Destination, Protocol: proto, Port: port}
		d := s.Decide()
		if !d.Valid || d.Rule != r.ID || d.Target != b.Profile {
			return false
		}
		if proto == "udp" && b.Profile == "alt11-tcp" {
			if d.Path != pathpolicy.Block {
				return false
			}
		} else if d.Path != pathpolicy.Assisted {
			return false
		}
	}
	return true
}

func decodeBinding(reader io.Reader) (zapBinding, error) {
	var b zapBinding
	raw, e := io.ReadAll(io.LimitReader(reader, 4097))
	if e != nil || len(raw) > 4096 || json.Unmarshal(raw, &b) != nil || !b.valid() {
		return zapBinding{}, errZapPath
	}
	wire, _ := json.Marshal(b)
	x, y := jsontext.Value(raw), jsontext.Value(wire)
	if x.Canonicalize() != nil || y.Canonicalize() != nil || !bytes.Equal(x, y) {
		return zapBinding{}, errZapPath
	}
	return b, nil
}

func zapSaved() (zapBinding, error) {
	f, e := os.OpenFile(zapPathState, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return zapBinding{}, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return zapBinding{}, errZapPath
	}
	b, e := decodeBinding(f)
	if e != nil || !zapRevision.MatchString(b.Revision) || !zapretBackupGeneration.MatchString(b.Generation) {
		return zapBinding{}, errZapPath
	}
	return b, nil
}

func syncZapState() error {
	dir, e := os.Open(filepath.Dir(zapPathState))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

func (b zapBinding) save() error {
	f, e := os.CreateTemp(filepath.Dir(zapPathState), ".zapret-path-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = json.NewEncoder(f).Encode(b); e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e != nil || closeErr != nil {
		return errZapPath
	}
	if e = os.Link(f.Name(), zapPathState); e != nil {
		return e
	}
	return syncZapState()
}

// Pin the saved generation (not a mutable "current" path), packaged program,
// stock data and roles. Never serialize host names in a status or error.
func (b zapBinding) pin(a roles.Resolver) (zapBinding, error) {
	s, gen, e := zapGeneration(a)
	if e != nil || gen == "" || s.Profile != b.Profile || !b.valid() {
		return zapBinding{}, errZapPath
	}
	b = b.candidate()
	b.Generation = filepath.Base(gen)
	machine, e := os.ReadFile("/etc/machine-id")
	if e != nil || len(machine) < 32 {
		return zapBinding{}, errZapPath
	}
	hash := sha256.New()
	hash.Write(machine)
	for _, v := range []any{b, a, s.Exceptions} {
		if json.NewEncoder(hash).Encode(v) != nil {
			return zapBinding{}, errZapPath
		}
	}
	for _, file := range []string{gen, gen + "/profile", gen + "/exclude-hosts.txt", zapScript, zapAssets} {
		e = filepath.WalkDir(file, func(path string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			info, e := d.Info()
			if e != nil || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
				return errZapPath
			}
			if d.IsDir() {
				return nil
			}
			if !info.Mode().IsRegular() || info.Size() > 32<<20 {
				return errZapPath
			}
			data, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			sum := fmt.Sprintf("%x", sha256.Sum256(data))
			if path == nfqBinary && sum != nfqDigest {
				return errZapPath
			}
			fmt.Fprintf(hash, "%s\x00%s\n", path, sum)
			return nil
		})
		if e != nil {
			return zapBinding{}, errZapPath
		}
	}
	if _, e = os.Stat(nfqBinary); e != nil {
		return zapBinding{}, errZapPath
	}
	b.Revision = fmt.Sprintf("%x", hash.Sum(nil))
	return b, nil
}

func zapPathNamespace() bool {
	here, e := os.Stat("/proc/self/ns/net")
	host, h := os.Stat("/proc/1/ns/net")
	// The sandboxed unit cannot inspect PID 1. systemd opens only this
	// namespace descriptor before dropping privileges.
	if os.IsPermission(h) && os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) && os.Getenv("LISTEN_FDS") == "1" && os.Getenv("LISTEN_FDNAMES") == "initial-netns" {
		syscall.CloseOnExec(3)
		host, h = os.Stat("/proc/self/fd/3")
	}
	lab, l := os.Stat("/run/netns/b5-zapret-path")
	return e == nil && h == nil && l == nil && !os.SameFile(here, host) && os.SameFile(here, lab)
}

func ZapretPath(ctx context.Context, args []string, input io.Reader, a roles.Resolver) error {
	if os.Geteuid() != 0 || len(args) == 0 {
		return errZapPath
	}
	if len(args) == 1 && args[0] == "unit" {
		_, e := fmt.Print(zapPathUnit)
		return e
	}
	if !zapPathNamespace() {
		return errZapPath
	}
	b, e := zapSaved()
	if len(args) == 1 && args[0] == "status" {
		if os.IsNotExist(e) {
			fmt.Println(`{"confirmed":false,"ready":false,"delivery":"unknown"}`)
			return nil
		}
		if e != nil {
			return errZapPath
		}
		return b.status(a)
	}
	if args[0] != "preview" {
		lock, e := os.OpenFile("/run/b5-zapret-path.lock", os.O_CREATE|syscall.O_NOFOLLOW|os.O_RDWR, 0600)
		if e != nil {
			return errZapPath
		}
		defer lock.Close()
		if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			return errors.New("zapret_path_busy")
		}
	}
	b, e = zapSaved()
	installer, x := os.OpenFile("/run/lock/debian-router-install.lock", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if x != nil {
		return errZapPath
	}
	defer installer.Close()
	if syscall.Flock(int(installer.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("install_busy")
	}
	switch {
	case len(args) == 1 && args[0] == "preview", len(args) == 2 && args[0] == "confirm":
		candidate, x := decodeBinding(input)
		if x != nil || candidate != candidate.candidate() {
			return errZapPath
		}
		fresh, x := candidate.pin(a)
		if x != nil || !fresh.allowed(a, false) || fresh.dry(ctx) != nil {
			return errZapPath
		}
		if args[0] == "preview" {
			if !os.IsNotExist(e) {
				return errZapPath
			}
			return json.NewEncoder(os.Stdout).Encode(fresh)
		}
		if fresh.Revision != args[1] {
			return errors.New("zapret_generation_changed")
		}
		if e == nil && b == fresh {
			return nil
		}
		if !os.IsNotExist(e) {
			return errZapPath
		}
		return fresh.save()
	case e != nil:
		return errZapPath
	case len(args) == 1 && args[0] == "run":
		return b.run(ctx, a, installer)
	case len(args) == 2 && args[0] == "release" && b.Revision == args[1]:
		if e = b.detach(); e != nil {
			return e
		}
		if e = os.Remove(zapPathState); e != nil {
			return errZapPath
		}
		return syncZapState()
	}
	return errZapPath
}
