#!/bin/bash
# Test only the fully isolated, fixed-address Debian 13 acceptance guest.
set -euo pipefail
test "$(hostname)" = b5-step96
test "$(systemd-detect-virt)" = kvm
test -z "$(ip route list default)"
test -z "$(ip -n ui24peers route list default)"
test "$(ip netns exec ui24peers sysctl -n net.ipv4.ip_forward)" = 0
test "$(ip -n ui24peers -o -4 addr show |wc -l)" = 2
test "$(cat /sys/class/net/enp2s0/address)" = 52:54:00:64:00:13
test "$(cat /sys/class/net/enp1s0/address)" = 52:54:00:64:00:11
ip -n ui24peers -o -4 addr show dev enp0s5 |grep -q '192.0.2.24/24'
ip -n ui24peers -o -4 addr show dev enp0s3 |grep -q '198.51.100.2/30'
ip -o -4 addr show dev enp1s0 |grep -q '198.51.100.1/30'
umask 077
work=$(mktemp -d /root/ui24-lease.XXXXXXXX)
pid=
dhcp=
cleanup() {
    if [ -n "$dhcp" ]; then kill -TERM "$dhcp" || true; wait "$dhcp" || true; fi
    if [ -n "$pid" ]; then kill -INT "$pid" || true; wait "$pid" || true; fi
    if ip -n ui24peers -o addr show dev enp0s5 |grep -q "192.0.2.100/24"; then ip -n ui24peers addr del 192.0.2.100/24 dev enp0s5; fi
    rm -f -- "$work/bound" "$work/lease" "$work/syn"
    rmdir "$work"
}
trap cleanup EXIT
cat >"$work/bound" <<'LEASE'
#!/bin/sh
if [ "$1" = bound ] && [ "$ip" = 192.0.2.100 ]; then ip addr add 192.0.2.100/24 dev enp0s5; fi
LEASE
chmod 700 "$work/bound"
ip netns exec ui24peers udhcpc -fnR -i enp0s5 -s "$work/bound" -t 4 -T 4 >"$work/lease" 2>&1 &
dhcp=$!
for _ in $(seq 1 32);do if ip -n ui24peers -o addr show dev enp0s5|grep -q "192.0.2.100/24";then break;fi;sleep 0.5;done
grep -q 'lease of 192.0.2.100 obtained from 192.0.2.1' "$work/lease"
kill -USR2 "$dhcp"
sleep 0.5
kill -TERM "$dhcp"
wait "$dhcp" || true
dhcp=
ip -n ui24peers addr del 192.0.2.100/24 dev enp0s5
test ! -s /var/lib/debian-router-lan/leases/dnsmasq.leases
for protocol in +tcp +notcp; do
    test "$(ip netns exec ui24peers dig @192.0.2.1 "$protocol" +short +tries=1 +time=2 router.home.arpa)" = 192.0.2.1
done
ip netns exec ui24peers curl -fsS --noproxy '*' --cacert /var/lib/debian-router-b5-2840/tls-lan/server.crt \
    --resolve router.home.arpa:8443:192.0.2.1 https://router.home.arpa:8443/healthz >/dev/null
for dev in enp1s0 enp2s0; do
    tcpdump -ni "$dev" -U -p -s 96 -l -nn 'tcp[tcpflags]&tcp-syn !=0' >"$work/syn" 2>/dev/null &
    pid=$!
    sleep 0.4
    ip netns exec ui24peers python3 -BI - "$dev" <<'PY'
import concurrent.futures
import socket
import sys

wan = sys.argv[1] == "enp1s0"
host = "198.51.100.1" if wan else "192.0.2.1"


def check(port):
    try:
        with socket.create_connection((host, port), timeout=1.5) as conn:
            assert not wan and port == 22 and conn.recv(32).startswith(b'SSH-')
    except (TimeoutError, ConnectionRefusedError):
        assert wan or port != 22


with concurrent.futures.ThreadPoolExecutor(7) as workers:
    list(workers.map(check, [22, 8000, 9000, 9443, 2375, 2376] + ([8443] if wan else [])))
PY
    sleep 0.4
    kill -INT "$pid"
    wait "$pid"
    pid=
    if [ "$dev" = enp1s0 ]; then
        server=198.51.100.1
        client=198.51.100.2
        blocked="22 8443"
    else
        server=192.0.2.1
        client=192.0.2.24
        blocked=""
        grep -F "$server.22 > $client." "$work/syn" | grep -Fq 'Flags [S.]'
    fi
    for port in 8000 9000 9443 2375 2376 $blocked; do
        grep -F "$client." "$work/syn" | grep -Fq " > $server.$port: Flags [S]"
        if grep -Fq "$server.$port > " "$work/syn"; then exit 1; fi
    done
done
for service in ssh debian-router-{agent,api,lan-dnsmasq}; do systemctl is-active --quiet "$service"; done
echo 'PASS DHCP, DNS UDP and TCP, LAN HTTPS, paired SSH and Docker TCP checks'
