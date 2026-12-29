package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

const shieldTable = "b5_proxy_lock"

func (g managedGrant) owner() string { return "mp_" + g.Revision[:24] }

func batchManaged(s string) error {
	_, e := tunRun([]byte(s), nftPath, "-f", "-")
	return e
}

func (g managedGrant) conditional() bool { return g.Source != "" || g.Domain != "" }

func (g managedGrant) shieldRules() string {
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s\nadd chain inet %s %s\n", shieldTable, shieldTable, g.owner())
	b.WriteString("add set inet " + shieldTable + " generation { type mark; size 1; elements = { 0 }; }\n")
	fmt.Fprintf(&b, "add chain inet %s guard { type filter hook forward priority -155; policy accept; }\n", shieldTable)
	for i, af := range []string{"ip", "ip6"} {
		extra := ""
		for _, set := range []string{"ready", "bound"} {
			fmt.Fprintf(&b, "add set inet %s %s%d { type ipv%d_addr; flags timeout; size 4; }\n", shieldTable, set, i, 4+i*2)
		}
		if g.conditional() {
			extra = fmt.Sprintf("%s daddr @bound%d ", af, i)
		}
		fmt.Fprintf(&b, `add rule inet %s guard iifname "%s" oifname "b5tun" ether saddr %s %s saddr %s meta l4proto { tcp, udp } %s daddr @ready%d %scounter return
`, shieldTable, g.LAN, g.Policy.Dual.MAC, af, g.endpoints()[i][0], af, i, extra)
	}
	// Neither an address reassignment nor another address on the same station
	// can fall through to main. INPUT, OUTPUT and unrelated stations are untouched.
	fmt.Fprintf(&b, `add rule inet %[1]s guard ether saddr %[2]s counter drop
add rule inet %[1]s guard ip saddr %[3]s counter drop
add rule inet %[1]s guard ip6 saddr %[4]s counter drop
`, shieldTable, g.Policy.Dual.MAC, g.Policy.Client, g.Policy.Dual.Client)
	return b.String()
}

func (g managedGrant) shield() error {
	if _, e := tunRun(nil, nftPath, "list", "table", "inet", shieldTable); e != nil {
		if err := batchManaged(g.shieldRules()); err != nil {
			return err
		}
		if _, err := g.protection(); err != nil {
			return errors.Join(err, g.removeNewShield())
		}
		return nil
	}
	_, e := g.protection()
	return e
}

func (g managedGrant) protection() (string, error) {
	rules, e := tunRun(nil, nftPath, "-s", "-y", "-t", "list", "table", "inet", shieldTable)
	if e != nil || !g.matchesShield(rules) {
		return "", errManaged
	}
	return rules, nil
}

// Compare the entire stateless table, including hook, order, fallthrough,
// type and capacity. Only the empty reservation for this revision is optional.
func (g managedGrant) matchesShield(rules string) bool {
	var want strings.Builder
	fmt.Fprintf(&want, "table inet %s { set generation { type mark size 1 } ", shieldTable)
	for i := 0; i < 2; i++ {
		for _, name := range []string{"ready", "bound"} {
			fmt.Fprintf(&want, "set %s%d { type ipv%d_addr size 4 flags timeout } ", name, i, 4+i*2)
		}
	}
	fmt.Fprintf(&want, "chain %s { } chain guard { type filter hook forward priority -155; policy accept; ", g.owner())
	for _, line := range strings.Split(g.shieldRules(), "\n") {
		if rule, ok := strings.CutPrefix(line, "add rule inet "+shieldTable+" guard "); ok {
			want.WriteString(rule + " ")
		}
	}
	got := strings.Join(strings.Fields(rules), " ")
	return got == want.String()+"} }" || got == want.String()+"} chain live_"+g.owner()+" { } }"
}

func (g managedGrant) unshield() error {
	if _, e := g.protection(); e != nil {
		return e
	}
	return g.removeNewShield()
}

func (g managedGrant) removeNewShield() error {
	return batchManaged("delete chain inet " + shieldTable + " " + g.owner() + "\ndelete table inet " + shieldTable + "\n")
}

func (g managedGrant) claim() error {
	return batchManaged("create chain inet " + shieldTable + " live_" + g.owner() + "\n")
}

func (g managedGrant) tag(s []byte) []byte {
	// The edge and the TUN table commit in the same transaction.
	s = bytes.ReplaceAll(s, []byte(`comment "`+tunOwner+`"`), []byte(`comment "`+g.owner()+`"`))
	return fmt.Appendf(s, "add chain inet %s %s\n", tunOwner, g.owner())
}

func (g managedGrant) withdraw() error {
	if _, err := g.protection(); err != nil {
		return err
	}
	if e := batchManaged(clearPermits("ready") + clearPermits("bound")); e != nil {
		return e
	}
	tables, e := tunRun(nil, nftPath, "list", "tables")
	if e != nil {
		return e
	}
	handles, e := taggedHandles(g.owner())
	if e != nil {
		return e
	}
	var b strings.Builder
	if strings.Contains(tables, "table inet "+tunOwner+"\n") {
		// This conditional deletion is also an ownership check in the transaction.
		fmt.Fprintf(&b, "delete chain inet %s %s\ndelete table inet %s\n", tunOwner, g.owner(), tunOwner)
	}
	for _, h := range handles {
		fmt.Fprintf(&b, "delete rule inet %s forward handle %s\n", firewallTable, h)
	}
	if b.Len() == 0 {
		return nil
	}
	return batchManaged(b.String())
}

// Pdeathsig destroys the nonpersistent TUN. Clean a partially installed
// generation only if its reservation survived, never flush a routing table.
func (g managedGrant) cleanup() error {
	rules, e := g.protection()
	if e != nil {
		return e
	}
	live := "live_" + g.owner()
	if !strings.Contains(rules, "chain "+live+" {") {
		return nil
	}
	if e = g.withdraw(); e != nil {
		return e
	}
	for _, af := range []string{"-4", "-6"} {
		rule := []string{af, "rule", "del", "pref", tunTable, "fwmark", tunBit + "/" + tunBit, "lookup", tunTable, "protocol", managedProtocol}
		route := []string{af, "route", "del", "unreachable", "default", "metric", "32767", "table", tunTable, "protocol", managedProtocol}
		if af == "-6" {
			_, _ = tunIP(af, "rule", "del", "oif", tunDevice, "lookup", tunTable)
		}
		_, _ = tunIP(rule...)
		_, _ = tunIP(route...)
		r, e := tunIP(af, "rule", "show")
		if e != nil || strings.Contains(r, tunTable) {
			return errManaged
		}
		r, e = tunIP(af, "route", "show", "table", "all")
		if e != nil || strings.Contains(r, "table "+tunTable) {
			return errManaged
		}
	}
	return batchManaged("delete chain inet " + shieldTable + " " + live + "\n")
}

func clearPermits(name string) string {
	return fmt.Sprintf("flush set inet %[1]s %[2]s0\nflush set inet %[1]s %[2]s1\n", shieldTable, name)
}

func (g managedGrant) permits(name string, seconds [2]int64, generation uint32) error {
	var b strings.Builder
	// Match the exact active claim, including after a concurrent withdrawal.
	fmt.Fprintf(&b, "flush chain inet %s live_%s\n", shieldTable, g.owner())
	if generation > 0 {
		fmt.Fprintf(&b, "delete element inet %s generation { %d }\nadd element inet %s generation { %d }\n", shieldTable, generation-1, shieldTable, generation)
	}
	b.WriteString(clearPermits(name))
	for i, v := range seconds {
		if v > 0 {
			fmt.Fprintf(&b, "add element inet %s %s%d { %s timeout %ds }\n", shieldTable, name, i, g.endpoints()[i][1], v)
		}
	}
	return batchManaged(b.String())
}

// Refresh only observations of a confirmed policy. No input rule, command,
// mark or caller-provided wall clock can broaden the approved grant.
func (g managedGrant) refresh(input io.Reader) error {
	if !g.conditional() {
		return errManaged
	}
	observed, e := pathpolicy.DecodeSnapshot(input)
	now := time.Now().Unix()
	if e != nil || observed.Sources == nil || observed.Sources.Ingress != g.LAN || observed.Sources.Generation == 0 ||
		observed.Sources.At > now || now-observed.Sources.At > 5 || len(observed.Occupied)+len(observed.Guards)+len(observed.Rules)+len(observed.Profiles) != 0 ||
		!observed.Forwarding || (observed.DNS != nil) != (g.Domain != "") {
		if err := g.permits("bound", [2]int64{}, 0); err != nil {
			return err
		}
		return errManaged
	}
	observed.Sources.At = now
	return g.permits("bound", g.lifetimes(observed, now), observed.Sources.Generation)
}

func (g managedGrant) lifetimes(observed pathpolicy.Snapshot, now int64) (ttl [2]int64) {
	for i, pair := range g.endpoints() {
		s := g.snapshot()
		s.Sources, s.DNS = observed.Sources, observed.DNS
		r := s.Rules[i]
		if g.Source != "" {
			r.Source, r.MAC = g.Source, ""
		}
		if g.Domain != "" {
			r.Destination = g.Domain
		}
		s.Rules = []pathpolicy.Rule{r}
		s.Packet = pathpolicy.Packet{Zone: "lan", MAC: g.Policy.Dual.MAC, Source: pair[0], Destination: pair[1], Protocol: "tcp", Port: 443}
		d := s.Decide()
		if d.Path != pathpolicy.Proxy || d.Source == nil || d.Source.Binding == nil {
			continue
		}
		until := d.Source.Binding.Until
		if g.Domain != "" {
			if d.Domain == nil || d.Domain.State != "managed" {
				continue
			}
			until = min(until, d.Domain.Until)
		}
		ttl[i] = max(0, until-now-1)
	}
	return ttl
}

func (g managedGrant) healthy() bool {
	if !tunReady(true) {
		return false
	}
	if _, err := g.protection(); err != nil {
		return false
	}
	active, e := os.Readlink(filepath.Join(proxy.ProfileStatePath, "active"))
	if e != nil || active != g.Generation {
		return false
	}
	handles, e := taggedHandles(g.owner())
	if e != nil || len(handles) != 4 {
		return false
	}
	for i, af := range []string{"-4", "-6"} {
		pair := g.endpoints()[i]
		path, e := tunIP(af, "route", "get", pair[1], "from", pair[0], "iif", g.LAN, "mark", tunBit)
		if e != nil || !strings.Contains(path, " dev "+tunDevice+" ") {
			return false
		}
	}
	return true
}

func (g managedGrant) monitor(ctx context.Context, done <-chan struct{}) error {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	first := true
	for {
		if !g.healthy() {
			return errors.New("managed_readback_failed")
		}
		if e := g.permits("ready", [2]int64{9, 9}, 0); e != nil {
			return e
		}
		if first {
			if socket := os.Getenv("NOTIFY_SOCKET"); socket != "" {
				c, e := net.Dial("unixgram", socket)
				if e != nil {
					return e
				}
				_, e = c.Write([]byte("READY=1"))
				c.Close()
				if e != nil {
					return e
				}
			}
			fmt.Println("managed proxy ready")
			first = false
		}
		select {
		case <-ctx.Done():
			return nil
		case <-done:
			return errors.New("managed_worker_stopped")
		case <-ticker.C:
		}
	}
}

func (g managedGrant) hasPermits(name string) bool {
	for i, pair := range g.endpoints() {
		if _, e := tunRun(nil, nftPath, "get", "element", "inet", shieldTable, fmt.Sprintf("%s%d", name, i), "{", pair[1], "}"); e != nil {
			return false
		}
	}
	return true
}

func managedStatus() error {
	g, e := readGrant()
	if os.IsNotExist(e) {
		fmt.Println(`{"confirmed":false,"ready":false}`)
		return nil
	}
	if e != nil {
		return e
	}
	rules, err := g.protection()
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"confirmed": true, "revision": g.Revision, "generation": g.Generation, "shield": err == nil,
		"ready":       err == nil && g.healthy() && strings.Contains(rules, "chain live_"+g.owner()+" {") && g.hasPermits("ready"),
		"bound":       g.conditional() && g.hasPermits("bound"),
		"conditional": g.conditional(), "delivery": "unknown",
	})
}
