"""Disposable signed root and two client views, Debian 13 KVM only."""
from pathlib import Path
import socketserver
import subprocess as sp
import sys
import time

from cryptography.hazmat.primitives.asymmetric import ec
import dns.dnssec as sec
import dns.flags
import dns.message
import dns.name
import dns.rdatatype as rt
import dns.rrset as rr

from resolver_lab import API, LAN, PRIMARY, SECONDARY, WAN, dig, guard, save

SERVER = "100.76.10.55"
ANCHOR = Path("/usr/share/dnsmasq-base/trust-anchors.conf")


def serve(root):
    key = ec.generate_private_key(ec.SECP256R1())
    public = sec.make_dnskey(key.public_key(), 13, flags=257)
    ds = sec.make_ds(dns.name.root, public, "SHA256")
    (root / "anchor").write_text("trust-anchor=.," + ds.to_text().replace(" ", ",") + "\n")
    now = int(time.time())

    def signed(section, data, bad=False):
        signature = sec.sign(data, key, dns.name.root, public, inception=now-300, expiration=now+3600)
        if bad:
            data = rr.from_text(data.name, 60, "IN", "A", "192.0.2.220")
        section.extend([data, rr.from_rdata(data.name, 60, signature)])

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            q = dns.message.from_wire(data)
            item = q.question[0]
            name = item.name.to_text()
            with (root / "signed-log").open("a") as out:
                print(name, rt.to_text(item.rdtype), file=out)
            result = dns.message.make_response(q)
            result.flags |= dns.flags.RA
            if item.rdtype == rt.DNSKEY and name == ".":
                signed(result.answer, rr.from_rdata(".", 60, public))
            elif item.rdtype == rt.DS and name == "unsigned.":
                signed(result.authority, rr.from_text("unsigned.", 60, "IN", "NSEC", "z. NS RRSIG NSEC"))
            elif item.rdtype == rt.A:
                record = rr.from_text(name, 60, "IN", "A", "192.0.2.112")
                if name.endswith(".unsigned."):
                    result.answer.append(record)
                else:
                    signed(result.answer, record, name.startswith("bad."))
            else:
                result.set_rcode(2)
            sock.sendto(result.to_wire(), self.client_address)

    server = socketserver.UDPServer((SERVER, 53), Handler)
    (root / "signed-ready").touch()
    server.serve_forever()


def views(request, base, root):
    unrestricted = dict(suffix="lab.internal", server=PRIMARY)
    specific = dict(suffix="lab.internal", server=SECONDARY, segment="192.0.2.100/32")
    private = dict(suffix="isolated.internal", server=SECONDARY, segment="192.0.2.101/32")
    failed = dict(suffix="down.internal", server="100.76.10.59")
    rules = [unrestricted, specific, private, failed]
    profile = dict(base, backup="", resolver=dict(transport="udp", fallback="closed", rules=rules))
    save(request, profile)
    for addr in ["127.0.0.1", "192.0.2.1"]:
        invalid = dict(specific, server=addr)
        save(request, dict(profile, resolver=dict(profile["resolver"], rules=[invalid])), 400)
    first, second = root / "primary", root / "secondary"
    dig("host.home.arpa", "192.0.2.11")
    dig("same.lab.internal", "192.0.2.54")
    extra = ["ip", "-n", "stage67-lan", "addr"]
    ip = "192.0.2.101"
    sp.check_call(extra + ["add", ip + "/24", "dev", "peer"])
    try:
        # The alias is temporary. Pin its neighbour to the fixture NIC so
        # cached negative ARP entries cannot obscure the DNS view check.
        mac = sp.check_output(LAN + ["cat", "/sys/class/net/peer/address"], text=True).strip()
        sp.check_call(["ip", "neigh", "replace", ip, "dev", "enp2s0", "lladdr", mac, "nud", "permanent"])
        local = sp.check_output(LAN + ["dig", "-b", ip, "@192.0.2.1", "router.home.arpa",
                                      "+short", "+tries=2", "+time=2"], text=True)
        assert local.strip() == "192.0.2.1"
        # Even a client-supplied ECS for the other segment must not select it.
        for ecs in ([], ["+subnet=192.0.2.100/32"]):
            result = sp.check_output(LAN + ["dig", "-b", ip, "@192.0.2.1", "same.lab.internal",
                                            "+short", "+tries=1", "+time=4"] + ecs, text=True)
            assert result.strip() == "192.0.2.53", result
    finally:
        sp.run(["ip", "neigh", "del", ip, "dev", "enp2s0"], check=False)
        sp.check_call(extra + ["del", ip + "/24", "dev", "peer"])
    dig("same.lab.internal", "192.0.2.54")
    for name in ("secret.isolated.internal", "unlisted.internal", "missing.down.internal"):
        dig(name, "SERVFAIL")
        assert name not in first.read_text() + second.read_text()
    assert "same.lab.internal" in first.read_text() and "same.lab.internal" in second.read_text()
    assert "client-metadata" not in first.read_text() + second.read_text()
    print("PASS 112 split horizon, forged ECS, stripped metadata, no fallback on blocked/private or down")


def clock(root):
    # Shift time only in a dedicated validating process, never in the guest kernel.
    faketime = Path("/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1")
    if not faketime.is_file():
        raise RuntimeError("The Debian amd64 DNSSEC fixture requires libfaketime")
    proc = sp.Popen(["env", f"LD_PRELOAD={faketime}",
                     "FAKETIME=+2d", "FAKETIME_DONT_FAKE_MONOTONIC=1", "dnsmasq", "-k",
                     "--no-hosts", "--no-resolv", "--bind-interfaces", "--listen-address=127.0.0.1",
                     "--port=16153", "--dnssec", "--conf-file=" + str(root / "anchor"),
                     "--server=" + SERVER])
    try:
        time.sleep(.5)
        result = sp.check_output(["dig", "@127.0.0.1", "-p", "16153", "good.signed.",
                                  "+dnssec", "+time=4", "+tries=1"], text=True)
        assert "SERVFAIL" in result and "EDE:" in result, result[:500]
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def check(request, base, root):
    guard()
    views(request, base, root)
    old = ANCHOR.read_bytes()
    addr = [SERVER + "/24", "dev", "peer"]
    sp.check_call(["ip", "-n", "stage67-wan", "addr", "add", *addr])
    server = sp.Popen(WAN + ["python3", __file__, str(root)])
    mounted = False
    try:
        for _ in range(60):
            if (root / "signed-ready").exists():
                break
            time.sleep(.1)
        assert (root / "signed-ready").exists()
        sp.check_call(["mount", "--bind", str(root / "anchor"), str(ANCHOR)])
        mounted = True
        cfg = dict(base, primary=SERVER, backup="", resolver=dict(transport="udp", fallback="closed", dnssec=True))
        save(request, cfg)
        revision = request(API)["revision"]

        def probe(name, expected):
            result = request(API + "/probe", 200, "POST", dict(name=name, revision=revision))
            assert result["validation"] == expected, (name, result, (root / "signed-log").read_text()[-250:])

        dig("good.signed", "192.0.2.112")
        dig("bad.signed", "SERVFAIL")
        probe("good.signed", "validated")
        assert "iifname \"lo\" ip saddr 192.0.2.1 ip daddr 192.0.2.1 tcp dport 53" in sp.check_output(
            ["nft", "list", "table", "inet", "debian_router_lan"], text=True)
        probe("bad.signed", "bogus")
        probe("www.unsigned", "insecure")
        clock(root)
        request(API + "/clear-cache", 204, "POST")
        probe("good.signed", "validated")
        server.terminate()
        server.wait(timeout=5)
        probe("unreachable.signed", "unknown")
        print("PASS 112 signed root validated, bogus SERVFAIL, insecure delegation, clock +2d rejected, recovered, offline unknown")
    finally:
        if mounted:
            sp.check_call(["umount", str(ANCHOR)])
        server.terminate()
        server.wait(timeout=5)
        sp.check_call(["ip", "-n", "stage67-wan", "addr", "del", *addr])
    assert old == ANCHOR.read_bytes()
    save(request, base)


if __name__ == "__main__":
    guard()
    serve(Path(sys.argv[1]))
