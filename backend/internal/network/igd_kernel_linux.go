package network

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

// A permit survives a stopped owner for at most one watchdog window.
// The grant deadline is monotonic. Refresh never extends that deadline.
const igdWatchdog = 5 * time.Second
const igdTick = 800 * time.Millisecond
const igdApplyBudget = 250 * time.Millisecond

const igdFlush = `flush map ip b5_igd tcp_ports
flush map ip b5_igd tcp_ids
flush map ip b5_igd udp_ports
flush map ip b5_igd udp_ids
flush set ip b5_igd active
`

const igdForward = `table ip fixture {
 chain forward {
 type filter hook forward priority filter; policy drop;
 ct mark & 0x80000000 != 0x00000000 meta mark != 0x40000000 drop
 ct state established,related accept
 iifname "wan0" oifname "lan0" ip daddr 192.0.2.11 tcp dport 41001 ct status dnat accept
 iifname "wan0" oifname "lan0" ip saddr 198.51.100.2 ip daddr { 192.0.2.10, 192.0.2.11 } tcp dport 40000-40009 ct status dnat accept
 iifname "wan0" oifname "lan0" ip saddr 198.51.100.2 ip daddr { 192.0.2.10, 192.0.2.11 } udp dport 40000-40009 ct status dnat accept
 }
}`

type igdKernel struct {
	handle         uint64
	static, schema string
	wanIndex       int
	wanMAC         string
}

func (k *igdKernel) ready() bool {
	wan, err := igdInterface(igdWAN, igdExternal+"/24")
	if err != nil || wan.Index != k.wanIndex || wan.HardwareAddr.String() != k.wanMAC || wan.Flags&net.FlagRunning == 0 {
		return false
	}
	enabled, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if e != nil || strings.TrimSpace(string(enabled)) != "1" || !igdIsolated() {
		return false
	}
	base, e := igdStatic()
	if e != nil || base != k.static {
		return false
	}
	filter, e := igdRun("/usr/sbin/nft", "", "-s", "list", "chain", "ip", "fixture", "forward")
	if e != nil || !slices.Equal(strings.Fields(string(filter)), strings.Fields(igdForward)) {
		return false
	}
	tables, e := igdRun("/usr/sbin/nft", "", "list", "tables")
	if e != nil {
		return false
	}
	names := strings.Split(strings.TrimSpace(string(tables)), "\n")
	slices.Sort(names)
	return slices.Equal(names, []string{"table bridge source_guard", "table ip b5_igd", "table ip fixture"})
}

type igdElement struct {
	Elem struct {
		Val              uint32
		Timeout, Expires *int
	}
}

func (e igdElement) valid(remaining time.Duration) bool {
	timeout, left := e.Elem.Timeout, e.Elem.Expires
	return timeout != nil && left != nil && *timeout >= 0 && *timeout <= int(igdWatchdog/time.Second) && *left >= 0 && *left <= *timeout &&
		time.Duration(*left)*time.Second <= remaining
}

func igdCheckElements(name string, items []json.RawMessage, grants igdGrants, now time.Time) bool {
	// Require the complete set of expected keys and values in every map.
	// A single missing target, timeout or conntrack token denies publication.
	expected := make(map[uint32]igdGrant)
	for _, g := range grants {
		if name == "active" {
			expected[g.Mark] = g
		} else if strings.HasPrefix(name, strings.ToLower(g.Protocol)+"_") {
			expected[uint32(g.External)] = g
		}
	}
	for _, raw := range items {
		var elem igdElement
		var pair []json.RawMessage
		if name != "active" {
			if json.Unmarshal(raw, &pair) != nil || len(pair) != 2 {
				return false
			}
			raw = pair[0]
		}
		if json.Unmarshal(raw, &elem) != nil {
			return false
		}
		g, ok := expected[elem.Elem.Val]
		if !ok || !elem.valid(g.Expires.Sub(now)) {
			return false
		}
		delete(expected, elem.Elem.Val)
		if strings.HasSuffix(name, "_ports") {
			var value struct{ Concat []json.RawMessage }
			var addr string
			var port uint16
			if json.Unmarshal(pair[1], &value) != nil || len(value.Concat) != 2 || json.Unmarshal(value.Concat[0], &addr) != nil ||
				json.Unmarshal(value.Concat[1], &port) != nil || g.Target != addr || g.Internal != port {
				return false
			}
		} else if strings.HasSuffix(name, "_ids") {
			var mark uint32
			if json.Unmarshal(pair[1], &mark) != nil || g.Mark != mark {
				return false
			}
		}
	}
	for _, g := range expected {
		if g.Expires.Sub(now) > igdApplyBudget {
			return false
		}
	}
	return true
}

func igdSchema(raw []byte, handle uint64, grants igdGrants, now time.Time) (string, error) {
	var root struct {
		Nftables []map[string]map[string]json.RawMessage
	}
	if json.Unmarshal(raw, &root) != nil || handle == 0 {
		return "", errIGDScope
	}
	want := map[string]string{"active": "set", "tcp_ids": "map", "udp_ids": "map", "tcp_ports": "map", "udp_ports": "map"}
	tables, rules, chains := 0, 0, 0
	for _, row := range root.Nftables {
		if len(row) != 1 {
			return "", errIGDScope
		}
		for kind, obj := range row {
			switch kind {
			case "table":
				var id uint64
				if json.Unmarshal(obj["handle"], &id) != nil || id != handle {
					return "", errIGDScope
				}
				tables++
			case "rule":
				rules++
			case "chain":
				chains++
			case "metainfo":
			case "map", "set":
				var name string
				var items []json.RawMessage
				if json.Unmarshal(obj["name"], &name) != nil || want[name] != kind {
					return "", errIGDScope
				}
				delete(want, name)
				if v, ok := obj["elem"]; ok {
					if json.Unmarshal(v, &items) != nil {
						return "", errIGDScope
					}
					delete(obj, "elem")
				}
				if !igdCheckElements(name, items, grants, now) {
					return "", errIGDScope
				}
			default:
				return "", errIGDScope
			}
		}
	}
	if tables != 1 || rules != 3 || chains != 2 || len(want) != 0 {
		return "", errIGDScope
	}
	// Handles and complete expressions must still match our newly created
	// empty table. Only elements and their decreasing timers may differ.
	schema, err := json.Marshal(root)
	return string(schema), err
}

func (k *igdKernel) inspect(grants igdGrants) error {
	data, err := igdRun("/usr/sbin/nft", "", "-j", "-a", "list", "table", "ip", "b5_igd")
	if err != nil {
		return err
	}
	schema, err := igdSchema(data, k.handle, grants, time.Now())
	if err != nil {
		return err
	}
	if k.schema == "" && len(grants) == 0 {
		k.schema = schema
	}
	if k.schema != schema {
		return errIGDScope
	}
	return nil
}

func igdBatch(grants igdGrants, now time.Time) (string, error) {
	var b strings.Builder
	b.WriteString(igdFlush)
	for _, g := range grants {
		ms := min(igdWatchdog, g.Expires.Sub(now)-igdApplyBudget).Milliseconds()
		if ms <= 0 || g.Mark&0x80000000 == 0 {
			return "", errIGDPolicy
		}
		proto := strings.ToLower(g.Protocol)
		fmt.Fprintf(&b, "add element ip b5_igd %s_ports { %d timeout %dms : %s . %d }\n", proto, g.External, ms, g.Target, g.Internal)
		fmt.Fprintf(&b, "add element ip b5_igd %s_ids { %d timeout %dms : %d }\n", proto, g.External, ms, g.Mark)
		fmt.Fprintf(&b, "add element ip b5_igd active { %d timeout %dms }\n", g.Mark, ms)
	}
	return b.String(), nil
}

func (k *igdKernel) commit(grants igdGrants) error {
	if !k.ready() || k.handle == 0 || igdHandleID() != k.handle {
		return errIGDScope
	}
	started := time.Now()
	batch, err := igdBatch(grants, started)
	if err != nil {
		return err
	}
	// Reserve the entire bounded update interval *before* handing the
	// timeout to nft. A late acknowledgement never confirms a grant.
	if _, err = igdRunUntil(started.Add(igdApplyBudget), "/usr/sbin/nft", batch, "-f", "-"); err != nil || time.Since(started) > igdApplyBudget {
		return errIGDScope
	}
	if !k.ready() {
		return errIGDScope
	}
	return k.inspect(grants)
}
