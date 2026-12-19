package network

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

// This map lives only for the lease. A missing entry, a full map or an
// established connection from a previous lease must never turn into direct.
const flowKey = "ct id . meta l4proto . th sport"

func (p tunPlan) recoveryRules(b *strings.Builder) {
	a := p.Policy
	fmt.Fprintf(b, `add map inet %[1]s decisions { typeof %[2]s : meta mark; flags dynamic,timeout; timeout 1h; size 4096; }
add chain inet %[1]s choose
add chain inet %[1]s assign_new
add rule inet %[1]s choose meta mark != 0 counter drop
add rule inet %[1]s choose meta mark set %[2]s map @decisions counter return
add rule inet %[1]s choose ct state new jump assign_new
add rule inet %[1]s choose meta mark set %[2]s map @decisions counter return
add rule inet %[1]s choose counter drop
`, tunOwner, flowKey)
	dst := a.Paths.Zapret
	client := fmt.Sprintf(`iifname "%s" ip saddr %s ether saddr %s ip daddr %s ct direction original`, p.lan, a.Client, a.Dual.MAC, dst)
	for _, port := range []string{"tcp dport 443", "udp dport 19302"} {
		fmt.Fprintf(b, `add rule inet %[1]s select %[2]s %[3]s fib daddr type != local jump choose
add rule inet %[1]s guard %[2]s %[3]s oifname "%[4]s" meta mark { 0, 0x02000000 } counter return
add rule inet %[1]s guard %[2]s %[3]s oifname "b5tun" meta mark 0x10000000 counter return
`, tunOwner, client, port, p.wan)
	}
	fmt.Fprintf(b, `add rule inet %[1]s guard iifname "%[2]s" ip saddr %[3]s ip daddr %[4]s counter drop
insert rule inet %[5]s forward position %[6]s iifname "%[2]s" oifname "b5tun" ip saddr %[3]s ip daddr %[4]s meta mark 0x10000000 counter accept comment "%[1]s"
insert rule inet %[5]s forward position %[6]s iifname "b5tun" oifname "%[2]s" ip saddr %[4]s ip daddr %[3]s ct state established,related counter accept comment "%[1]s"
`, tunOwner, p.lan, a.Client, dst, firewallTable, p.position)
}

func assignFlows(k pathpolicy.Kind) error {
	mark, ok := map[pathpolicy.Kind]string{pathpolicy.Direct: "0x00000000", pathpolicy.Proxy: tunBit, pathpolicy.Assisted: "0x02000000", pathpolicy.Block: ""}[k]
	if !ok {
		return errors.New("unknown_path")
	}
	// One transaction replaces only the decision for unseen flows.
	batch := "flush chain inet " + tunOwner + " assign_new\n"
	if k != pathpolicy.Block {
		batch += fmt.Sprintf("add rule inet %s assign_new add @decisions { %s : %s } counter comment \"new-%s\"\n", tunOwner, flowKey, mark, k)
	} else {
		batch += "add rule inet " + tunOwner + " assign_new counter drop comment \"new-block\"\n"
	}
	if _, err := tunRun([]byte(batch), nftPath, "-c", "-f", "-"); err != nil {
		return err
	}
	if _, err := tunRun([]byte(batch), nftPath, "-f", "-"); err != nil {
		return err
	}
	actual, err := tunRun(nil, nftPath, "-s", "list", "chain", "inet", tunOwner, "assign_new")
	if err != nil || (k == pathpolicy.Block && !strings.Contains(actual, "counter drop")) ||
		(k != pathpolicy.Block && !strings.Contains(actual, "add @decisions { "+flowKey+" : "+mark+" }")) ||
		!strings.Contains(actual, `comment "new-`+string(k)+`"`) {
		return errors.New("path_readback_failed")
	}
	return nil
}
