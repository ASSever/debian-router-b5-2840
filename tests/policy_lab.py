"""Exercise an explicit proxy in the disposable Debian release VM."""
import json
import secrets
import socket
import subprocess as sp
import time
import urllib.error
import urllib.request


def echo(host, source="127.0.0.4"):
    result = sp.run(["curl", "--max-time", "5", "--silent", "--interface", source,
                     "--noproxy", "", "--proxy", "socks5h://127.0.0.1:11080",
                     "http://" + host + ":18996"], capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else "blocked"


def check(client, origin):
    assert socket.gethostname() == "b5-step96"
    assert sp.check_output(["systemd-detect-virt"], text=True).strip() == "kvm"
    url = origin + "/api/proxy/profile"

    def read():
        with client.open(url, timeout=10) as response:
            return json.load(response), response.headers["ETag"]

    def put(profile, tag, status=200):
        headers = {"Content-Type": "application/json", "Origin": origin}
        if tag:
            headers["If-Match"] = tag
        req = urllib.request.Request(url, json.dumps(profile).encode(), headers, method="PUT")
        try:
            with client.open(req, timeout=24) as response:
                assert status == response.status
                assert json.load(response) == profile
                assert read() == (profile, response.headers["ETag"])
        except urllib.error.HTTPError as error:
            assert error.code == status, (error.code, json.load(error).get("error"))

    previous, tag = read()
    assert tag and echo("via.lab.test") == "127.0.0.2"
    assert echo("[::1]") == "::1"
    suffix = secrets.token_hex(4) + ".policy.test"
    direct, denied, via = [x + "." + suffix for x in ("a", "b", "c")]
    rules = [
        dict(match="exact", domain=denied, target="block"),
        dict(match="exact", domain=direct, target="direct", network="tcp", source="127.0.0.4"),
        dict(match="suffix", domain=suffix, target="group:lab", source="127.0.0.0/8"),
        dict(match="cidr", domain="127.0.0.1/32", network="tcp", target="block"),
        dict(match="cidr", domain="::/0", target="block"),
    ]
    draft = dict(previous, default="block", rules=rules)
    put(draft, None, 409)
    put(dict(draft, rules=[dict(rules[0], network="shell")]), tag, 400)
    assert read() == (previous, tag)
    try:
        put(draft, tag)
        put(previous, tag, 409)
        assert echo(direct) == "127.0.0.1"
        assert echo(denied) == "blocked"
        assert echo(via) == "127.0.0.2"
        assert echo("127.0.0.1") == "blocked"
        assert echo("[::1]") == "blocked"
        assert echo("unknown-" + suffix) == "blocked"
        time.sleep(.5)
        def log(unit):
            return sp.check_output(["journalctl", "-u", unit, "-o", "cat"], text=True)

        local, remote = log("local103"), log("remote103")
        assert direct in local and direct not in remote
        assert via in remote and via not in local
        assert denied not in local + remote and "unknown-" + suffix not in local + remote
        assert echo(direct, "127.0.0.5") == "127.0.0.2"
        reordered = dict(draft, rules=[rules[0], rules[2], rules[1], *rules[3:]])
        put(reordered, read()[1])
        assert echo(direct) == "127.0.0.2" and echo(denied) == "blocked"
        print("PASS 103 shared IP, local/remote DNS, source, CIDR, block, order and stale edit")
    finally:
        put(previous, read()[1])
    assert echo("via.lab.test") == "127.0.0.2"
    print("PASS 103 previous profile restored")
