//go:build linux

package pathpolicy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"reflect"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const editorSocket = "/run/debian-router-agent/path-editor/owner.sock"

// The only owned hook is a new table in a dedicated namespace. A second
// owner cannot attach to it. Losing the observer never removes the drop.
const editorTable = `create table inet b5_editor
table inet b5_editor {
 set generation { type mark; elements = { 0 }; }
 set allow4 { type ether_addr . ipv4_addr . ipv4_addr . inet_proto . inet_service; flags timeout; }
 set allow6 { type ether_addr . ipv6_addr . ipv6_addr . inet_proto . inet_service; flags timeout; }
 counter accepted { }
 counter denied { }
 chain forward { type filter hook forward priority -10; policy drop;
  iifname "exit" ct state established,related accept
  oifname "exit" iifname %[1]q meta l4proto { tcp, udp } ether saddr . ip saddr . ip daddr . meta l4proto . th dport @allow4 counter name accepted accept
  oifname "exit" iifname %[1]q meta l4proto { tcp, udp } ether saddr . ip6 saddr . ip6 daddr . meta l4proto . th dport @allow6 counter name accepted accept
  counter name denied drop
 }
}
`

func runNFT(input string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", args...)
	cmd.Stdin = bytes.NewBufferString(input)
	return cmd.Output()
}
func installEditor(batch string) error {
	_, err := runNFT(batch, "-f", "-")
	return err
}
func observeEditor(st *EditorState) error {
	buf, err := runNFT("", "-j", "list", "table", "inet", "b5_editor")
	var table struct {
		Entries []struct {
			Counter *struct {
				Name    string
				Packets uint64
			}
			Set *struct {
				Name string
				Elem []json.RawMessage
			}
		} `json:"nftables"`
	}
	if err != nil || json.Unmarshal(buf, &table) != nil {
		return ErrEditOffline
	}
	var seen int
	for _, el := range table.Entries {
		if el.Counter != nil {
			switch el.Counter.Name {
			case "accepted":
				st.Allowed = el.Counter.Packets
				seen |= 1
			case "denied":
				st.Denied = el.Counter.Packets
				seen |= 2
			}
		}
		if el.Set != nil && el.Set.Name == "generation" && len(el.Set.Elem) == 1 && string(el.Set.Elem[0]) == strconv.FormatUint(uint64(st.Generation), 10) {
			seen |= 4
		}
	}
	if seen != 7 {
		return ErrEditOffline
	}
	return nil
}

// fd 3 must be the operator's original network namespace, opened before
// isolation. Check actual links too, including links not used by this plan.
func isolatedEditor(ingress string) bool {
	var parent, here unix.Stat_t
	ns, err := unix.IoctlRetInt(3, unix.NS_GET_NSTYPE)
	if err != nil || ns != unix.CLONE_NEWNET || unix.Fstat(3, &parent) != nil || unix.Stat("/proc/self/ns/net", &here) != nil || parent.Ino == here.Ino || ingress == "exit" {
		return false
	}
	out, err := exec.Command("/usr/sbin/ip", "-j", "-d", "link", "show").Output()
	var links []struct {
		Name string `json:"ifname"`
		Info struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if err != nil || json.Unmarshal(out, &links) != nil {
		return false
	}
	var input, output bool
	for _, l := range links {
		if l.Name == "lo" {
			continue
		}
		if l.Info.Kind != "bridge" && l.Info.Kind != "veth" {
			return false
		}
		if l.Name == ingress {
			input = true
		}
		if l.Name == "exit" && l.Info.Kind == "veth" {
			output = true
		}
	}
	return input && output
}

func peer(c *net.UnixConn, group int) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var ok bool
	return raw.Control(func(fd uintptr) {
		u, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		ok = e == nil && (group == 0 && u.Uid == 0 || group != 0 && int(u.Gid) == group)
	}) == nil && ok
}

type editorResponse struct {
	State *EditorState `json:"state,omitempty"`
	Error string       `json:"error,omitempty"`
}

func (e *editor) handle(c *net.UnixConn, gid int) {
	defer c.Close()
	if !peer(c, gid) {
		return
	}
	c.SetDeadline(time.Now().Add(4 * time.Second))
	var apply [1]byte
	if _, err := io.ReadFull(c, apply[:]); err != nil || apply[0] > 1 {
		return
	}
	r, err := DecodeEdit(c, apply[0] == 1)
	var st EditorState
	if err == nil {
		err = observeEditor(&e.state)
	}
	if err == nil {
		st, err = e.execute(r, time.Now().Unix(), installEditor)
	}
	if err == nil && r.Mode == "apply" {
		err = observeEditor(&st)
	}
	if err != nil {
		json.NewEncoder(c).Encode(editorResponse{Error: err.Error()})
		return
	}
	json.NewEncoder(c).Encode(editorResponse{State: &st})
}

// Re-observation must prove the same bindings and DNS answers. A changed
// scope requires a new owner. Fresh evidence alone never renews permissions.
func (e *editor) refresh(next Snapshot, now int64) error {
	candidate, err := openEditor(next, now)
	if err != nil {
		return err
	}
	a, b := e.base, candidate.base
	if len(a.Sources.Observations) != len(b.Sources.Observations) || len(a.DNS.Replies) != len(b.DNS.Replies) {
		return ErrEditConflict
	}
	for i, o := range a.Sources.Observations {
		n := b.Sources.Observations[i]
		if n.Key != o.Key || n.IP != o.IP || n.Origin != o.Origin || n.Seen < o.Seen {
			return ErrEditConflict
		}
	}
	for i, o := range a.DNS.Replies {
		n := b.DNS.Replies[i]
		if n.Key != o.Key || n.Name != o.Name || n.Type != o.Type || n.ID != o.ID || n.Seen < o.Seen || !bytes.Equal(n.Wire, o.Wire) {
			return ErrEditConflict
		}
	}
	if a.Sources.Ingress != b.Sources.Ingress || a.Packet.Port != b.Packet.Port || !reflect.DeepEqual(a.Local, b.Local) || !reflect.DeepEqual(a.DNS.Targets, b.DNS.Targets) {
		return ErrEditConflict
	}
	e.base = b
	return nil
}

func RunEditor() error {
	if os.Geteuid() != 0 {
		return ErrEditOffline
	}
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		return ErrEditInvalid
	}
	s, err := DecodeSnapshot(bytes.NewReader(scanner.Bytes()))
	if err != nil {
		return err
	}
	e, err := openEditor(s, time.Now().Unix())
	if err != nil || !isolatedEditor(s.Sources.Ingress) {
		return ErrEditInvalid
	}
	var dir unix.Stat_t
	if unix.Lstat("/run/debian-router-agent/path-editor", &dir) != nil || dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Mode&0777 != 0750 || dir.Uid != 0 || dir.Gid == 0 {
		return ErrEditOffline
	}
	gid := int(dir.Gid)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: editorSocket, Net: "unix"})
	if err != nil {
		return ErrEditOffline
	}
	defer l.Close()
	if os.Chown(editorSocket, 0, gid) != nil || os.Chmod(editorSocket, 0660) != nil || installEditor(fmt.Sprintf(editorTable, s.Sources.Ingress)) != nil {
		return ErrEditOffline
	}
	defer installEditor("flush set inet b5_editor allow4\nflush set inet b5_editor allow6\n")
	updates := make(chan Snapshot)
	go func() {
		for scanner.Scan() {
			v, err := DecodeSnapshot(bytes.NewReader(scanner.Bytes()))
			if err != nil {
				cancel()
				return
			}
			select {
			case updates <- v:
			case <-ctx.Done():
				return
			}
		}
		if scanner.Err() != nil {
			cancel()
		}
	}()
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		select {
		case v := <-updates:
			if err = e.refresh(v, time.Now().Unix()); err != nil {
				return err
			}
		default:
		}
		l.SetDeadline(time.Now().Add(250 * time.Millisecond))
		c, err := l.AcceptUnix()
		if err != nil {
			if os.IsTimeout(err) {
				continue
			}
			return ErrEditOffline
		}
		e.handle(c, gid)
	}
	return nil
}

func SendEdit(ctx context.Context, r EditRequest) (EditorState, error) {
	var empty EditorState
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", editorSocket)
	if err != nil {
		return empty, ErrEditOffline
	}
	defer conn.Close()
	c := conn.(*net.UnixConn)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var op byte
	if r.Mode == "apply" {
		op = 1
	}
	if !peer(c, 0) {
		return empty, ErrEditOffline
	}
	if _, err = c.Write([]byte{op}); err != nil || json.NewEncoder(c).Encode(r) != nil || c.CloseWrite() != nil {
		return empty, ErrEditOffline
	}
	var resp editorResponse
	if json.NewDecoder(io.LimitReader(c, 512*1024)).Decode(&resp) != nil {
		return empty, ErrEditOffline
	}
	if resp.State != nil && resp.Error == "" {
		return *resp.State, nil
	}
	for _, candidate := range []error{ErrEditConflict, ErrEditExpired, ErrEditInvalid} {
		if resp.Error == candidate.Error() {
			return empty, candidate
		}
	}
	return empty, ErrEditOffline
}
