"""Feed a timed reference with observed WG/Proxy results in a KVM guest only."""
from contextlib import ExitStack
import os
import resource
import subprocess as sp
import sys
import time

import path_health_lab as health
import reserve_simulation_lab as sim


def exercise(stack):
    plan, servers, cleanup = health.setup(stack)
    _, policy, reference, expected, _ = next(c for c in sim.cases() if c[0] == "route4")
    before = health.read_state()
    events = []
    ids = set()
    for seq in range(1, 11):
        fail = seq in (4, 5)
        round_result = health.run_round(plan, "single" if fail else "online",
                                        {("wg", 4, "echo"): ("no_reply", "down")} if fail else {}, ids)
        assert round_result["generation"] == policy["generation"]
        assert round_result["expires_ms"] > time.time_ns()//1000000
        actual = {r["profile"]: r["state"] for r in round_result["results"]
                  if r["family"] == 4 and r["protocol"] == "udp" and r["service"] == "echo"}
        assert actual["plain"] == "up"
        events.append(sim.sample(seq, actual["wg"], actual["proxy"], protocol="udp", generation=1))
    # Preserve the measured order and capabilities, normalize only wall time and names.
    assert events == reference
    trace = sim.invoke(dict(policy=policy, events=events))
    assert "".join({"block": "-", "alpha": "a", "beta": "b"}[f["selected"]]
                   for f in trace["frames"]) == expected
    assert [t["at_ms"] for t in trace["history"]] == [3000, 5000, 10000]
    assert before == health.read_state() and health.observe_wg() == (40, 20)
    assert all(server.poll() is None for server in servers.values())
    assert len(health.EVENTS.read_text().splitlines()) == 200
    print("PASS 200 receiver records, 198 replies, 2 silent W4 echo, control intact, no clear WG",
          "route4 replay", expected, "rules and routes unchanged")
    cleanup()


if __name__ == "__main__":
    assert __debug__ and os.geteuid() == 0
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    if sys.argv[1:] == ["child"]:
        with ExitStack() as context:
            exercise(context)
    else:
        assert not sys.argv[1:] and os.getpid() != 1
        assert sp.check_output(["systemd-detect-virt"]).strip() == b"kvm"
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-Bu", __file__, "child"],
               timeout=200, check=True)
