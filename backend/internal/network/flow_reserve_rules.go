package network

import (
	"fmt"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

// flowGuard is a CAS against the policy, including its profiles and epoch.
// A replacement by the policy owner removes the old assignments wholesale.
func flowGuard(s pathpolicy.Snapshot) string {
	w := s.PairWitness()
	return fmt.Sprintf("delete chain inet b5_pair %s\nadd chain inet b5_pair %s\n", w, w)
}

const flowPort = 9205

var flowTags = [2]string{"0x20000004", "0x10000004"}

// The base pair still enforces the VPN-only source, control and probes.
// The two marks below are private conntrack labels, never routing marks.
// No packet in scope can fall through to the base policy on a lookup miss.
func (p flowPlan) setup() string {
	var b strings.Builder
	s := p.Health.Snapshot
	pair := s.Pair
	client := p.Health.Clients[1]
	b.WriteString(flowGuard(s))
	b.WriteString(`create chain inet b5_pair flow_select
create chain inet b5_pair flow_gate
insert rule inet b5_pair choose jump flow_select
insert rule inet b5_pair gate jump flow_gate
`)
	for i, x := range pair.Exits()[:2] {
		fmt.Fprintf(&b, "insert rule inet b5_pair translate oifname %q ct mark %s counter masquerade\n", x.Device, flowTags[i])
	}
	for f, af := range []string{"ip", "ip6"} {
		id := f*2 + 4
		fmt.Fprintf(&b, `create map inet b5_pair flow_next%d { type inet_proto : mark; flags timeout; }
create set inet b5_pair flow_live%d { type inet_proto; flags timeout; }
`, id, id)
		for _, proto := range []string{"tcp", "udp"} {
			set := flowSet(id, proto)
			fmt.Fprintf(&b, "create set inet b5_pair %s { typeof ct id . ct mark; flags dynamic,timeout; timeout %ds; gc-interval 1s; size %d; }\n", set, p.Lifetime, p.Capacity)
			match := fmt.Sprintf("iifname %q ether saddr %s %s saddr %s %s daddr %s meta l4proto %s th dport %d", pair.Ingress, client.MAC, af, client.Source[f], af, p.Health.Target[f], proto, flowPort)
			reply := fmt.Sprintf("oifname %q %s saddr %s %s daddr %s meta l4proto %s th sport %d", pair.Ingress, af, p.Health.Target[f], af, client.Source[f], proto, flowPort)
			fmt.Fprintf(&b, `add rule inet b5_pair flow_select %s ct direction original ct state new ct mark 0 meta mark 0 fib daddr type != local ct mark set meta l4proto map @flow_next%d add @%s { ct id . ct mark }
`, match, id, set)
			for i, x := range pair.Exits()[:2] {
				fmt.Fprintf(&b, `add rule inet b5_pair flow_select %s ct direction original ct mark %s meta mark 0 ct id . ct mark @%s meta mark set %s counter accept
add rule inet b5_pair flow_gate %s ct direction original ct mark %s ct id . ct mark @%s meta l4proto @flow_live%d meta mark %s oif %d oifname %q meta oifkind "veth" counter accept
add rule inet b5_pair flow_gate %s ct direction reply ct state established ct mark %s ct id . ct mark @%s meta l4proto @flow_live%d iif %d iifname %q meta iifkind "veth" counter accept
`, match, flowTags[i], set, x.Mark, match, flowTags[i], set, id, x.Mark, x.Index, x.Device, reply, flowTags[i], set, id, x.Index, x.Device)
			}
			fmt.Fprintf(&b, `add rule inet b5_pair flow_select %s counter drop
add rule inet b5_pair flow_gate %s counter drop
add rule inet b5_pair flow_gate %s counter drop
`, match, match, reply)
		}
	}
	return b.String()
}

func flowCommit(batch string) error {
	for _, args := range [][]string{{"-c", "-f", "-"}, {"-f", "-"}} {
		if _, err := tunRun([]byte(batch), nftPath, args...); err != nil {
			return err
		}
	}
	return nil
}

func flowSet(family int, protocol string) string {
	return fmt.Sprintf("flow_ids%d_%s", family, protocol)
}

func (s *flowSession) leases(revoke bool) string {
	var b strings.Builder
	snap := s.plan.Health.Snapshot
	b.WriteString(flowGuard(snap))
	for _, family := range []int{4, 6} {
		fmt.Fprintf(&b, "flush map inet b5_pair flow_next%d\nflush set inet b5_pair flow_live%d\n", family, family)
	}
	now := s.now()
	for _, l := range s.lanes {
		family, proto := l.policy.Family, l.policy.Protocol
		ttl := l.frame.FreshUntil - now - 500
		active := !revoke && l.frame.Selected != "block" && ttl > 0
		if !active || now >= l.leaseUntil {
			fmt.Fprintf(&b, "flush set inet b5_pair %s\n", flowSet(family, proto))
			l.leaseUntil = 0
		}
		if !active {
			continue
		}
		for i, x := range snap.Pair.Exits()[:2] {
			if l.frame.Selected == x.Profile {
				fmt.Fprintf(&b, "add element inet b5_pair flow_next%d { %s timeout %dms : %s }\n", family, proto, ttl, flowTags[i])
				fmt.Fprintf(&b, "add element inet b5_pair flow_live%d { %s timeout 15s }\n", family, proto)
				l.leaseUntil = now + 14500
			}
		}
	}
	return b.String()
}

func (s *flowSession) publish() error {
	if err := flowCommit(s.leases(false)); err != nil {
		return err
	}
	return s.readback()
}

func (s *flowSession) readback() error {
	for _, family := range []int{4, 6} {
		raw, err := tunRun(nil, nftPath, "-n", "list", "map", "inet", "b5_pair", fmt.Sprintf("flow_next%d", family))
		if err != nil {
			return err
		}
		for _, lane := range s.lanes {
			if lane.policy.Family != family {
				continue
			}
			lane.applied = "block"
			key := "6"
			if lane.policy.Protocol == "udp" {
				key = "17"
			}
			for _, line := range strings.Split(strings.ReplaceAll(raw, ",", "\n"), "\n") {
				prefix, _, _ := strings.Cut(line, " timeout ")
				tokens := strings.Fields(prefix)
				if len(tokens) == 0 || tokens[len(tokens)-1] != key {
					continue
				}
				for i, tag := range flowTags {
					if strings.Contains(line, ": "+tag) {
						lane.applied = s.plan.Health.Snapshot.Pair.Exits()[i].Profile
					}
				}
			}
			if lane.applied != lane.frame.Selected && lane.frame.FreshUntil > s.now()+500 || lane.applied != "block" && lane.applied != lane.frame.Selected {
				return errFlow
			}
		}
	}
	return nil
}

func (s *flowSession) freeze() error { return flowCommit(s.leases(true)) }
