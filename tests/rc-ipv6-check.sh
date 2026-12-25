#!/bin/sh
# Read-only assertions inside the disposable two-segment KVM lab.
# Run after applying static dual stack and before confirming the pending profile.
set -eu
[ "$(systemd-detect-virt)" = kvm ]
[ "$(hostname)" = b5-step96 ]
[ -d /run/netns ] && [ -e /run/netns/stage67-lan ]
if systemd-analyze cat-config systemd/networkd.conf |
    grep -Eq '^[[:space:]]*ManageForeign(Routes|RoutingPolicyRules)[[:space:]]*=[[:space:]]*(no|false|0)'; then
    echo "Expected stock networkd foreign-object management" >&2
    exit 1
fi
ready() {
    ip -4 rule show | grep -Eq '^24224:[[:space:]]+from all iif enp2s0 lookup 24224$' &&
    ip -6 rule show | grep -Eq '^24226:[[:space:]]+from all iif enp2s0 lookup 24226$' &&
    ip -4 route show table 24224 | grep -q '^default via .* dev enp1s0 ' &&
    ip -6 route show table 24226 | grep -q '^default via .* dev enp1s0 '
}
# networkd can remove rules asynchronously while bringing up the link.
n=0
consecutive=0
while [ "$n" -lt 20 ]; do
    sleep 1
    n=$((n+1))
    if ready; then
        consecutive=$((consecutive+1))
        if [ "$consecutive" -ge 5 ]; then
            echo "PASS: both policy rules and gateways present for five checks"
            exit 0
        fi
    else
        consecutive=0
    fi
done
echo "Dual-stack policy did not converge" >&2
exit 1
