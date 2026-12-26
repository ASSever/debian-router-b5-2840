"""Run one controlled DNS probe without changing the client resolver."""
import argparse
import ipaddress
import json
import secrets
import socket
import time

import dns.exception
import dns.flags
import dns.message
import dns.rcode


def read_exact(sock, length, deadline):
    data = bytearray()
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock.settimeout(remaining)
        part = sock.recv(length - len(data))
        if not part:
            raise EOFError
        data.extend(part)
    return bytes(data)


def probe(server, name, kind, tcp=False, source=None, timeout=4.0, port=0):
    address = ipaddress.ip_address(server)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    request = dns.message.make_query(name, kind, id=secrets.randbelow(65536))
    packet = request.to_wire()
    start = time.monotonic()
    event = dict(id=request.id, family=address.version, type=kind, transport="tcp" if tcp else "udp",
                 started_ns=time.time_ns(), phase="socket")
    try:
        with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            event["phase"] = "bind"
            sock.bind((source or ("::" if family == socket.AF_INET6 else "0.0.0.0"), port))
            event["port"] = sock.getsockname()[1]
            event["phase"] = "connect"
            sock.connect((str(address), 53))
            event["phase"] = "send"
            sock.sendall((len(packet).to_bytes(2, "big") if tcp else b"") + packet)
            event["sent_ns"] = time.time_ns()
            event["phase"] = "receive"
            if tcp:
                deadline = time.monotonic() + timeout
                size = int.from_bytes(read_exact(sock, 2, deadline), "big")
                wire = read_exact(sock, size, deadline)
            else:
                wire = sock.recv(65535)
            event["received_ns"] = time.time_ns()
            event["phase"] = "validate"
            reply = dns.message.from_wire(wire)
            if not request.is_response(reply) or reply.question != request.question:
                event["error"] = "mismatched-reply"
            else:
                event.update(phase="reply", rcode=dns.rcode.to_text(reply.rcode()),
                             truncated=bool(reply.flags & dns.flags.TC),
                             answers=sum(len(rr) for rr in reply.answer
                                         if rr.rdtype == request.question[0].rdtype))
    except (OSError, EOFError, dns.exception.DNSException) as error:
        event.update(error=type(error).__name__, errno=getattr(error, "errno", None),
                     winerror=getattr(error, "winerror", None))
    event["elapsed_ms"] = round((time.monotonic() - start) * 1000, 2)
    return event


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=ipaddress.ip_address)
    parser.add_argument("--source", type=ipaddress.ip_address)
    parser.add_argument("--port", type=int, default=0, help="Local port, default automatic")
    parser.add_argument("--via", choices=("dhcp", "explicit"), required=True,
                        help="How the numeric server address was obtained")
    parser.add_argument("--case", choices=("local", "public", "negative", "lab"), required=True)
    parser.add_argument("--type", choices=("A", "AAAA"), default="A")
    parser.add_argument("--tcp", action="store_true")
    parser.add_argument("--label", help="Isolated lab case only")
    args = parser.parse_args()
    if args.source and args.source.version != args.server.version:
        parser.error("Choose source and server of the same address family")
    if args.port and not 1024 <= args.port <= 65535:
        parser.error("Choose a free non-privileged source port")
    names = {"local": "router.home.arpa.", "public": "example.com.",
             "negative": "b5-" + secrets.token_hex(6) + ".example.com."}
    if args.case == "lab":
        if (str(args.server) not in ("192.0.2.1", "2001:db8:64:1::1")
                or args.label not in ("cache", "missing", "delay", "truncate", "v6", "tcp")):
            parser.error("Expected a predefined case and the isolated LAN address")
        name = args.label + ".path.test."
    else:
        if args.label:
            parser.error("Labels belong to isolated lab tests only")
        name = names[args.case]
    result = probe(args.server, name, args.type, args.tcp,
                   str(args.source) if args.source else None, port=args.port)
    result.update(via=args.via, case=args.label or args.case)
    print(json.dumps(result, sort_keys=True))
    return int("error" in result)


if __name__ == "__main__":
    raise SystemExit(main())
