package sqm

import (
	"fmt"
	"net"
	"strconv"
)

type Client struct {
	MAC      string `json:"mac"`
	Up       int    `json:"up_kbit"`
	Down     int    `json:"down_kbit"`
	Priority string `json:"priority"`
}

func (p Profile) validClients() bool {
	if p.Clients == nil {
		return true
	}
	if p.Mode != "fq_codel" || len(p.Clients) == 0 || len(p.Clients) > 8 {
		return false
	}
	seen := map[string]bool{}
	for _, c := range p.Clients {
		mac, err := net.ParseMAC(c.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() != c.MAC || c.MAC == "00:00:00:00:00:00" || seen[c.MAC] {
			return false
		}
		seen[c.MAC] = true
		if c.Up < 128 || c.Up > p.Up || c.Down < 128 || c.Down > p.Down {
			return false
		}
		if c.Priority != "high" && c.Priority != "normal" && c.Priority != "low" {
			return false
		}
	}
	return true
}

type lane struct {
	id, leaf, mac    string
	rate, ceil, prio int
}

// LAN ingress is upload, LAN egress is download. On WAN the hooks are reversed.
func (s state) hook(i int) string {
	if len(s.Profile.Clients) > 0 {
		i = 1 - i
	}
	return sides[i].hook
}
func (p Profile) lanes(i int) []lane {
	total := []int{p.Up, p.Down}[i]
	// The default class shares the link with configured clients. Reserve a
	// weighted share, then allow borrowing up to each independent ceiling.
	clients := append([]Client{{Up: p.Up, Down: p.Down, Priority: "normal"}}, p.Clients...)
	weights := map[string]int{"high": 4, "normal": 2, "low": 1}
	priorities := map[string]int{"high": 0, "normal": 3, "low": 6}
	sum := 0
	for _, c := range clients {
		sum += weights[c.Priority]
	}
	result := make([]lane, 0, len(clients))
	for j, c := range clients {
		cap := []int{c.Up, c.Down}[i]
		result = append(result, lane{id: fmt.Sprintf("b500:1%d", j), leaf: fmt.Sprintf("b51%d:", j), mac: c.MAC, rate: min(cap, total*weights[c.Priority]/sum), ceil: cap, prio: priorities[c.Priority]})
	}
	return result
}
func macKey(i int) string  { return []string{"src_mac", "dst_mac"}[i] }
func kbit(rate int) string { return strconv.Itoa(rate) + "kbit" }

func (p Profile) shapeClients(i int, dev string) error {
	total := []int{p.Up, p.Down}[i]
	overhead := strconv.Itoa(p.Overhead)
	if err := run(tc, "class", "add", "dev", dev, "parent", "b500:", "classid", "b500:1", "htb", "rate", kbit(total), "overhead", overhead); err != nil {
		return err
	}
	for j, l := range p.lanes(i) {
		if err := run(tc, "class", "add", "dev", dev, "parent", "b500:1", "classid", l.id, "htb", "rate", kbit(l.rate), "ceil", kbit(l.ceil), "prio", strconv.Itoa(l.prio), "quantum", "1514", "overhead", overhead); err != nil {
			return err
		}
		if err := run(tc, "qdisc", "add", "dev", dev, "parent", l.id, "handle", l.leaf, "fq_codel"); err != nil {
			return err
		}
		if j > 0 {
			if err := run(tc, "filter", "add", "dev", dev, "parent", "b500:", "protocol", "all", "pref", strconv.Itoa(41150+j), "flower", macKey(i), l.mac, "classid", l.id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p Profile) clientsReady(i int, dev string, q []queue) bool {
	var classes []struct {
		Class, Handle, Parent string
		Root                  bool
		Rate, Ceil            int64
		Prio, Overhead        int
	}
	var filters []struct {
		Pref           int
		Kind, Protocol string
		Options        *struct {
			ClassID string
			Keys    map[string]string
		}
	}
	if !query(&classes, tc, "class", "show", "dev", dev) || !query(&filters, tc, "filter", "show", "dev", dev, "parent", "b500:") {
		return false
	}
	total := []int{p.Up, p.Down}[i]
	want := map[string]lane{"b500:1": {rate: total, ceil: total}}
	leaves := map[string]string{}
	matches := map[int]lane{}
	for j, l := range p.lanes(i) {
		want[l.id] = l
		leaves[l.leaf] = l.id
		if j > 0 {
			matches[41150+j] = l
		}
	}
	root := false
	for _, x := range q {
		if x.Kind == "htb" && x.Handle == "b500:" && x.Options.Default == "0x10" && !root {
			root = true
			continue
		}
		if x.Kind != "fq_codel" || x.Parent == "" || leaves[x.Handle] != x.Parent {
			return false
		}
		delete(leaves, x.Handle)
	}
	for _, c := range classes {
		if c.Class == "fq_codel" {
			continue
		}
		l, ok := want[c.Handle]
		if !ok || c.Class != "htb" || c.Rate != int64(l.rate)*125 || c.Ceil != int64(l.ceil)*125 || c.Overhead != p.Overhead || c.Prio != l.prio || c.Root != (c.Handle == "b500:1") || (!c.Root && c.Parent != "b500:1") {
			return false
		}
		delete(want, c.Handle)
	}
	for _, f := range filters {
		if f.Options == nil {
			continue
		}
		l, ok := matches[f.Pref]
		if !ok || f.Kind != "flower" || f.Protocol != "all" || f.Options.ClassID != l.id || len(f.Options.Keys) != 1 || f.Options.Keys[macKey(i)] != l.mac {
			return false
		}
		delete(matches, f.Pref)
	}
	return root && len(want) == 0 && len(matches) == 0 && len(leaves) == 0
}
