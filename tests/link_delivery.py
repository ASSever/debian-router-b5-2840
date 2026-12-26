"""Numbered, rate-limited IPv4 UDP between two explicitly paired test endpoints."""
import argparse
import ipaddress
import json
import socket
import struct
import sys
import threading
import time

SIZE = 1000
PPS = 400
TAIL = .5
HEADER = struct.Struct("!16sBI")
PADDING = bytes(SIZE - HEADER.size)
MODES = ("idle", "incoming", "both")


def delivery(sent, arrivals):
    seen = set()
    high = -1
    duplicates = reordered = 0
    if not 0 <= sent <= 30 * PPS:
        raise ValueError("invalid sender total")
    for seq in arrivals:
        if not 0 <= seq < sent:
            raise ValueError("sequence outside confirmed send range")
        if seq in seen:
            duplicates += 1
            continue
        seen.add(seq)
        if seq < high:
            reordered += 1
        high = max(seq, high)
    lost = sent - len(seen)
    return dict(sent=sent, received=len(arrivals), unique=len(seen), duplicates=duplicates,
                reordered=reordered, lost=lost, loss=lost / sent if sent else None)


def compare(router, peer):
    if not router["router"] or peer["router"] or router["window"] != peer["window"]:
        raise ValueError("expected both ends of one window")
    if "break" in router.get("change", {}):
        raise ValueError("interrupted statistics window")
    result = {}
    for name, tx, rx in [("incoming", peer, router), ("outgoing", router, peer)]:
        mode = tx["window"]["mode"]
        active = mode == "both" or (mode == "incoming" and not tx["router"])
        if not tx["complete"] or not rx["complete"] or bool(tx["sent"]) != active:
            raise ValueError("incomplete endpoint report")
        result[name] = delivery(tx["sent"], rx["arrivals"])
    return result


def endpoint(local, remote, interface):
    src, dst = (ipaddress.IPv4Address(address) for address in (local[0], remote[0]))
    if src == dst or any(not 1024 <= p <= 65535 for p in (local[1], remote[1])):
        raise ValueError("expected distinct test hosts and unprivileged ports")
    networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "192.0.2.0/24", "100.76.10.0/24")
    if not any(src in ipaddress.ip_network(net) and dst in ipaddress.ip_network(net) for net in networks):
        raise ValueError("use a shared private or fixture network")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        if sys.platform == "win32":
            index = int(interface)
            option = getattr(socket, "IP_UNICAST_IF", 31)
            sock.setsockopt(socket.IPPROTO_IP, option, struct.pack("!I", index))
            if sock.getsockopt(socket.IPPROTO_IP, option) != index:
                raise OSError("wrong outgoing interface")
        else:
            socket.if_nametoindex(interface)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
            if sock.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\0") != interface.encode():
                raise OSError("wrong bound interface")
        sock.bind(local)
        sock.connect(remote)
        if sock.getsockname() != local or sock.getpeername() != remote:
            raise OSError("endpoint mismatch")
        sock.settimeout(.1)
        return sock
    except BaseException:
        sock.close()
        raise


def synchronize(sock, tag, router):
    # Only a paired peer can start the bounded stream. Never echo received data.
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        try:
            sock.send(tag + (b"open" if router else b"ready"))
            packet = sock.recv(SIZE + 1)
        except TimeoutError:
            continue
        except (ConnectionRefusedError, ConnectionResetError):
            # The other socket may not be bound yet. After start any error aborts.
            time.sleep(.1)
            continue
        if router and packet == tag + b"ready":
            sock.send(tag + b"start")
            return
        if not router and packet == tag + b"start":
            return
    raise TimeoutError("no response from paired endpoint")


def measure(sock, tag, router, mode, seconds, *, sample=None, check=None):
    if len(tag) != 16 or mode not in MODES or not 1 <= seconds <= 30:
        raise ValueError("invalid window")
    if check:
        check()
    synchronize(sock, tag, router)
    start = time.monotonic() + .3
    end = start + seconds
    window = dict(tag=tag.hex(), mode=mode, seconds=seconds, payload=SIZE, pps=PPS)
    before = sample() if sample else None
    if time.monotonic() >= start:
        raise TimeoutError("statistics took too long")
    arrivals = []
    counts = [[0, 0] for _ in range(seconds + 1)]
    errors = []

    def receive():
        try:
            while time.monotonic() < end + TAIL:
                try:
                    packet = sock.recv(SIZE + 1)
                except TimeoutError:
                    continue
                if packet in (tag + b"open", tag + b"ready"):
                    continue
                if len(packet) != SIZE or packet[HEADER.size:] != PADDING:
                    raise ValueError("unexpected datagram")
                marker, sender, seq = HEADER.unpack_from(packet)
                if marker != tag or sender != int(not router) or len(arrivals) >= seconds * PPS * 2:
                    raise ValueError("unexpected sender or excessive traffic")
                arrivals.append(seq)
                counts[min(seconds, max(0, int(time.monotonic() - start)))][1] += 1
        except Exception as error:
            errors.append(error)

    reader = threading.Thread(target=receive, daemon=True)
    reader.start()
    sent = 0
    active = mode == "both" or (mode == "incoming" and not router)
    time.sleep(max(0, start - time.monotonic()))
    started_ns = time.time_ns()
    next_check = start
    while (now := time.monotonic()) < end:
        if errors:
            raise errors[0]
        if check and now >= next_check:
            check()
            next_check += 1
            continue
        if not active:
            time.sleep(min(.05, end - now))
            continue
        due = start + sent / PPS
        if due > now:
            time.sleep(due - now)
            continue
        if now - due > .1:
            raise TimeoutError("sender fell behind schedule")
        if sock.send(HEADER.pack(tag, int(router), sent) + PADDING) != SIZE:
            raise OSError("short datagram")
        sent += 1
        counts[int(now - start)][0] += 1
    reader.join(1.5)
    if reader.is_alive():
        raise TimeoutError("receiver did not finish")
    if errors:
        raise errors[0]
    if check:
        check()
    result = dict(router=router, window=window, started_ns=started_ns, sent=sent, arrivals=arrivals,
                  per_second=counts, complete=True, finished_ns=time.time_ns())
    if sample:
        from link_window import difference
        after = sample()
        result.update(before=before, after=after, change=difference(before, after))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface", help="Linux device name or Windows interface index")
    parser.add_argument("local")
    parser.add_argument("local_port", type=int)
    parser.add_argument("peer")
    parser.add_argument("peer_port", type=int)
    parser.add_argument("tag", type=bytes.fromhex, help="unique 16-byte window ID in hex")
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--router", action="store_true", help="Linux side with counter snapshots")
    parser.add_argument("--virtual", action="store_true", help="KVM test fixture only")
    args = parser.parse_args()
    observe = None
    if args.router:
        from link_window import sample

        def observe():
            return sample(args.interface, virtual=args.virtual)

        observe()  # Reject a missing device before opening the test socket.
    with endpoint((args.local, args.local_port), (args.peer, args.peer_port), args.interface) as sock:
        result = measure(sock, args.tag, args.router, args.mode, args.seconds, sample=observe)
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
