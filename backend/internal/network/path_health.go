package network

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
	"golang.org/x/sys/unix"
)

// A round is explicit, ephemeral and limited to the isolated pair topology.
// A/B observe the two protected profiles. C is a separate direct control.
// Nothing here changes a route, grants access or selects a replacement.
type healthRequest struct {
	Snapshot    pathpolicy.Snapshot `json:"snapshot"`
	Certificate string              `json:"certificate"`
	Target      [2]netip.Addr       `json:"target"`
	Clients     [3]healthClient     `json:"clients"`
}

type healthClient struct {
	MAC    string        `json:"mac"`
	Source [2]netip.Addr `json:"source"`
	Exit   [2]netip.Addr `json:"exit"`
}

type healthResult struct {
	Profile  string `json:"profile"`
	Revision string `json:"revision"`
	Family   int    `json:"family"`
	Service  string `json:"service"`
	Protocol string `json:"protocol"`
	Started  int64  `json:"started_ms"`
	Duration int64  `json:"duration_ms"`
	Outcome  string `json:"outcome"`
	Exit     string `json:"exit,omitempty"`
	State    string `json:"state"`
}

type healthRound struct {
	ID         string         `json:"id"`
	Generation uint32         `json:"generation"`
	Plan       string         `json:"plan"`
	Expires    int64          `json:"expires_ms"`
	State      string         `json:"state"`
	Results    []healthResult `json:"results,omitempty"`
}

var errHealth = errors.New("invalid_health_plan")
var errHealthOwner = errors.New("health_owner_changed")

func decodeHealth(r io.Reader) (healthRequest, error) {
	var req healthRequest
	const limit = 80 << 10
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &req) != nil {
		return req, errHealth
	}
	b, err := json.Marshal(req)
	actual, want := jsontext.Value(raw), jsontext.Value(b)
	if err != nil || actual.Canonicalize() != nil || want.Canonicalize() != nil || !bytes.Equal(actual, want) {
		return req, errHealth
	}
	s := req.Snapshot
	if s.Pair == nil || s.Pair.Generation == 0 || s.Pair.Generation >= 1<<31 || !s.Forwarding ||
		len(req.Certificate) > 8192 || !x509.NewCertPool().AppendCertsFromPEM([]byte(req.Certificate)) {
		return req, errHealth
	}
	if _, err = s.PairBatch(); err != nil {
		return req, errHealth
	}
	for family, target := range req.Target {
		if !healthTarget(target, family) {
			return req, errHealth
		}
		seen := map[netip.Addr]bool{target: true}
		for i, client := range req.Clients {
			for _, ip := range []netip.Addr{client.Source[family], client.Exit[family]} {
				if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" || ip.Is4() != (family == 0) || seen[ip] {
					return req, errHealth
				}
				seen[ip] = true
			}
			for _, proto := range []string{"tcp", "udp"} {
				s.Packet = pathpolicy.Packet{Zone: "lan", MAC: client.MAC, Source: client.Source[family].String(), Destination: target.String(), Protocol: proto, Port: 9201}
				d := s.Decide()
				if !d.Valid || d.Target != s.Pair.Exits()[i].Profile || d.Reason != "selected" {
					return req, errHealth
				}
			}
		}
	}
	return req, nil
}

func healthTarget(ip netip.Addr, family int) bool {
	if ip.Zone() != "" {
		return false
	}
	if family == 0 {
		return netip.MustParsePrefix("198.51.100.0/24").Contains(ip)
	}
	return netip.MustParsePrefix("2001:db8::/32").Contains(ip)
}

// Validate the real owners, forwarding plane and current CAS marker, without
// applying the next transaction. A generation change invalidates all siblings.
func healthOwner(s pathpolicy.Snapshot) (string, error) {
	policy := s.PairWitness()
	next := *s.Pair
	next.Generation++
	s.Pair = &next
	batch, err := SeparateBatch(s)
	if err != nil {
		return "", errHealthOwner
	}
	first, _, _ := strings.Cut(batch, "\n")
	owner, ok := strings.CutPrefix(first, "delete chain inet b5_pair ")
	if !ok {
		return "", errHealthOwner
	}
	for _, name := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		data, err := os.ReadFile("/proc/sys/net/" + name)
		if err != nil || strings.TrimSpace(string(data)) != "1" {
			return "", errHealthOwner
		}
	}
	table, err := tunRun(nil, nftPath, "-s", "-t", "list", "table", "inet", "b5_pair")
	if err != nil || !strings.Contains(table, "chain "+owner+" {") || !strings.Contains(table, "chain "+policy+" {") || strings.Count(table, "chain policy_") != 1 {
		return "", errHealthOwner
	}
	return table, nil
}

func healthNamespace(name string) bool {
	a, e := os.Stat("/proc/self/ns/net")
	b, f := os.Stat("/run/netns/" + name)
	init, g := os.Stat("/proc/1/ns/net")
	return e == nil && f == nil && g == nil && os.SameFile(a, b) && !os.SameFile(a, init)
}

const healthPeriod = 3 * time.Second
const healthTTL = 15 * time.Second

// One process per source network stack. The only possible targets and ports
// are numeric documentation addresses and the fixed health protocol.
func (req healthRequest) probe(ctx context.Context, index int, parent *os.File) ([]healthResult, error) {
	name := string("abc"[index])
	exe, err := os.Executable()
	if err != nil {
		return nil, errHealthOwner
	}
	cmd := exec.CommandContext(ctx, ipBinary, "netns", "exec", name, exe, "path-health", name)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.ExtraFiles = []*os.File{parent}
	raw, _ := json.Marshal(req)
	cmd.Stdin = bytes.NewReader(raw)
	data, err := cmd.Output()
	var rows []healthResult
	count := 6
	if index == 2 {
		count += 2
	}
	if err != nil || len(data) > 16384 || json.Unmarshal(data, &rows) != nil || len(rows) != count {
		return nil, errHealthOwner
	}
	return rows, nil
}

func (req healthRequest) worker(name string, out io.Writer) error {
	index := strings.Index("abc", name)
	if len(name) != 1 || index < 0 || !healthNamespace(name) {
		return errHealthOwner
	}
	parent, err := os.Stat("/proc/self/fd/3")
	router, e := os.Stat("/run/netns/stage67-lan")
	if err != nil || e != nil || !os.SameFile(parent, router) {
		return errHealthOwner
	}
	links, err := net.Interfaces()
	link, e := net.InterfaceByName("peer")
	if err != nil || e != nil || len(links) != 2 || link.HardwareAddr.String() != req.Clients[index].MAC || link.Flags&net.FlagUp == 0 {
		return errHealthOwner
	}
	raw, err := tunIP("-j", "-d", "link", "show", "peer")
	var info []struct {
		Info struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if err != nil || json.Unmarshal([]byte(raw), &info) != nil || len(info) != 1 || info[0].Info.Kind != "veth" {
		return errHealthOwner
	}
	return json.NewEncoder(out).Encode(req.measure(index))
}

// A failure unique to one path is scoped to the tested capability. If no
// independent success exists, keep unknown. Never promote a DNS result to TLS,
// an ICMP error to an application reply or one family to the other.
func assessHealth(rows []healthResult) {
	type key struct {
		family            int
		service, protocol string
	}
	live := map[key]bool{}
	for _, r := range rows {
		if r.Outcome == "ok" {
			live[key{r.Family, r.Service, r.Protocol}] = true
		}
	}
	for i := range rows {
		r := &rows[i]
		r.State = "unknown"
		if r.Outcome == "ok" {
			r.State = "up"
		} else if r.Outcome != "local" && r.Outcome != "wrong_exit" && live[key{r.Family, r.Service, r.Protocol}] {
			r.State = "down"
		}
	}
}

func (r *healthRound) finish(rows []healthResult, unchanged bool, now, deadline time.Time) {
	if !unchanged || !now.Before(deadline) || now.UnixMilli() >= r.Expires {
		r.State = "discarded"
		r.Results = nil
		return
	}
	assessHealth(rows)
	r.State = "complete"
	r.Results = rows
}

// PathHealth is a bounded diagnostic on stdin/stdout, never an agent RPC.
func PathHealth(args []string, in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 || len(args) > 1 {
		return errHealth
	}
	req, err := decodeHealth(in)
	if err != nil {
		return err
	}
	if len(args) == 1 {
		return req.worker(args[0], out)
	}
	return req.runHealth(out)
}

func (req healthRequest) runHealth(out io.Writer) error {
	if !healthNamespace("stage67-lan") {
		return errHealthOwner
	}
	lock, err := os.Open("/run/netns")
	if err != nil {
		return errHealthOwner
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("health_busy")
	}
	parent, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return errHealthOwner
	}
	defer parent.Close()
	before, err := healthOwner(req.Snapshot)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(req)
	nonce := make([]byte, 16)
	rand.Read(nonce)
	start := time.Now()
	deadline := start.Add(healthTTL)
	round := healthRound{ID: fmt.Sprintf("%x", nonce), Generation: req.Snapshot.Pair.Generation, Plan: fmt.Sprintf("%x", sha256.Sum256(raw)), Expires: deadline.UnixMilli(), State: "unknown"}
	enc := json.NewEncoder(out)
	if err = enc.Encode(round); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var results [3][]healthResult
	var failures [3]error
	for i := range req.Clients {
		wg.Go(func() { results[i], failures[i] = req.probe(ctx, i, parent) })
	}
	wg.Wait()
	time.Sleep(time.Until(start.Add(healthPeriod)))
	after, err := healthOwner(req.Snapshot)
	var rows []healthResult
	for i, r := range results {
		if failures[i] != nil {
			return errHealthOwner
		}
		rows = append(rows, r...)
	}
	round.finish(rows, ctx.Err() == nil && err == nil && after == before, time.Now(), deadline)
	return enc.Encode(round)
}
