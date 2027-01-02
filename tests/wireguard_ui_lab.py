"""Private pipe for wireguard_ui.cjs. Run under a bounded service, never log the pipe."""
import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import resource
import socket
import sqlite3
import subprocess as sp
import sys
import threading
import time

from wireguard_api_lab import BASE, Session, compare, server, start_api
from wireguard_psk_lab import (CLIENT, CLIENT6, DIRECT, INSIDE, LAB, LAN, WAN, baseline,
                               key_pair, ns, run, sandbox, spawn, topology, traffic)

lock = threading.Lock()


def send(**message):
    with lock:
        print(json.dumps(message), flush=True)


def read_tls(i, sock):
    try:
        while packet := sock.recv(16384):
            send(id=i, data=base64.b64encode(packet).decode())
    except OSError:
        pass
    finally:
        send(id=i, end=True)


def relay(sockets, message):
    # The only target is the test API inside the new, disconnected network.
    i = message["id"]
    assert isinstance(i, int) and 0 <= i < 8192
    if "open" in message:
        assert i not in sockets and len(sockets) < 32
        sock = sockets[i] = socket.create_connection(("127.0.0.1", 8081), timeout=80)
        threading.Thread(target=read_tls, args=(i, sock), daemon=True).start()
    elif "end" in message:
        sockets.pop(i).close()
    else:
        try:
            sockets[i].sendall(base64.b64decode(message["data"], validate=True))
        except OSError:
            sockets[i].close()


def exercise():
    topology(sandbox())
    with ExitStack() as stack:
        password = start_api(stack)
        peer, profile, hidden = key_pair(stack)
        hidden.append(password)
        config = profile.replace(", fd77::2/128", "").replace(", ::/0", "").split("PersistentKeepalive")[0]
        audit = Session(BASE, hidden)
        audit.login(password)
        before = baseline()
        traffic([DIRECT, CLIENT6])
        assert not sys.stdin.isatty() and not sys.stdout.isatty()
        assert sys.stdin.readline(64).strip() == "private-ui-test"
        send(config=config, password=password, cert=(BASE/"tls/server.crt").read_text())
        sockets = {}
        while True:
            message = json.loads(sys.stdin.readline(131072))
            if "id" in message:
                relay(sockets, message)
                continue
            command = message["test"]
            state = audit.status()
            compare(state)
            client = state["client"]
            if command == "empty":
                assert "profile" not in client and before == baseline()
            elif command == "protected":
                assert client["kill_switch"] == "blocked" and not client["active"]
                traffic(["blocked", "blocked"])
            elif command == "tunnel":
                assert client["kill_switch"] == "tunnel_only"
                for _ in range(6):
                    if audit.probe(state) == "ok":
                        break
                    time.sleep(1)
                else:
                    raise AssertionError("peer did not recover")
                traffic([INSIDE[0], "blocked"])
                assert audit.status()["client"]["handshake_age_seconds"] is not None
            elif command == "outage":
                peer(run("wg", "genpsk"))
                assert audit.probe(state) == "failed"
                traffic(["blocked", "blocked"])
            elif command == "repair":
                peer(None)
            elif command == "direct":
                assert client["kill_switch"] == "off" and not client["active"]
                traffic([DIRECT, CLIENT6])
                assert before == baseline()
            elif command == "download":
                data = server.change("export", name="one", confirm_secret=True, raw=True)
                assert hashlib.sha256(data).hexdigest() == message["digest"]
                hidden.append(data.split(b"PrivateKey = ")[1].splitlines()[0].decode())
                server.wire(stack, "test193a", data)
                for proto in ("tcp", "udp"):
                    spawn(stack, LAN, sys.executable, "-B", LAB, "echo", CLIENT, proto, "9112")
            elif command == "server":
                assert state["server"]["active"]
                server.reconnect("test193a", data)
                server.ping("test193a", CLIENT, True)
                server.ping("test193a", "192.0.2.101", False)
                for proto in ("tcp", "udp"):
                    assert ns("test193a", sys.executable, "-B", LAB, "probe", CLIENT, proto,
                              "9112", "10.73.0.2") == "10.73.0.2"
                assert audit.status()["server"]["peers"][0]["handshake_unix"] > 0
            elif command == "revoked":
                assert state["server"]["active"] and not state["server"]["peers"]
                assert run("ss", "-H", "-uan", "sport", "=", "51820")
                server.reconnect("test193a", data)
                server.ping("test193a", CLIENT, False)
                for proto in ("tcp", "udp"):
                    assert ns("test193a", sys.executable, "-B", LAB, "probe", CLIENT, proto,
                              "9112", "10.73.0.2") == "blocked"
                assert ns("test193a", "wg", "show", "wga", "latest-handshakes").split()[-1] == "0"
            elif command == "expire":
                # Only this disposable API's database under private /run.
                with sqlite3.connect(BASE / "router.db") as db:
                    db.execute("update sessions set expires_at=unixepoch()-1")
                audit.login(password)
            elif command == "done":
                assert not state["server"]["active"] and not state["server"]["peers"]
                assert not client["active"] and "profile" not in client
                assert state["startup"]["mode"] == "off" and before == baseline()
                audit.logout()
                with sqlite3.connect("file:" + str(BASE / "router.db") + "?mode=ro", uri=True) as db:
                    assert db.execute("select count(*) from sessions where expires_at>unixepoch()").fetchone() == (0,)
                for path in [Path("/run/api.log"), *BASE.glob("router.db*")]:
                    raw = path.read_bytes()
                    assert all(value.encode() not in raw for value in hidden)
                send(passed=command)
                return
            else:
                raise AssertionError("unknown test")
            send(passed=command)


if __name__ == "__main__":
    assert __debug__ and os.geteuid() == 0
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    if sys.argv[1:] == ["--child"]:
        exercise()
    else:
        assert not sys.argv[1:] and os.getpid() != 1
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-B", "-u", __file__, "--child"],
               timeout=390, check=True)
