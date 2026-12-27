#!/bin/bash
# Run from the test binary directory in a disposable, provisioned VM.
set -euo pipefail
test "$(id -u)" = 0
test "$(systemd-detect-virt)" = kvm
test -x ./privilegedagent.test
test -x ./router-api.test
test -d /var/lib/stage67-private
umask 077
export B5_PROJECTION_GUEST=normal
./router-api.test -test.run '^TestNetworkProjectionReadOnly$'
./privilegedagent.test -test.run '^TestProjectionRejectsRoleChangeBetweenReads$'
./privilegedagent.test -test.run '^TestNetworkProjectionGuest$'
unshare --mount --propagation private bash -euo pipefail <<'INNER'
mount -t tmpfs -o noswap,mode=700,size=1M tmpfs /tmp
dir=/etc/systemd/network
state=/var/lib/debian-router-agent
mkdir /tmp/profiles
cp -a "$dir/." /tmp/profiles/
test -f /tmp/profiles/20-router-dhcp.hosts
mv /tmp/profiles/20-router-dhcp.hosts /tmp/hidden
mount --bind /tmp/profiles "$dir"
B5_PROJECTION_GUEST=hidden ./privilegedagent.test -test.run '^TestNetworkProjectionGuest$'
umount "$dir"
python3 -I - <<'PY'
import json
from pathlib import Path
src = Path("/var/lib/debian-router-agent/network-transaction.json")
doc = json.loads(src.read_bytes())
assert doc["stage"] in ("rolled-back", "confirmed")
Path("/tmp/pending").write_text(json.dumps(doc | {"stage": "pending"}))
PY
mount --bind /tmp/pending "$state/network-transaction.json"
B5_PROJECTION_GUEST=pending ./privilegedagent.test -test.run '^TestNetworkProjectionGuest$'
umount "$state/network-transaction.json"
# An unsatisfied network writer must prevent a snapshot, even for this reader.
flock -x "$state/wan.lock" env B5_PROJECTION_GUEST=pending ./privilegedagent.test -test.run '^TestNetworkProjectionGuest$'
INNER
./privilegedagent.test -test.run '^TestNetworkProjectionGuest$'
flock -w 2 /var/lib/debian-router-agent/wan.lock true
flock -w 2 /run/lock/debian-router-install.lock true
echo PASS-isolated-guest-hidden-pending-contended-and-released
