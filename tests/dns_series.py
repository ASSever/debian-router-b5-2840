"""Paced, single-attempt DNS measurements for the isolated LAN fixture."""
import collections
import json
import math
import time

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode


def outcome(query, reply, expected):
    if not query.is_response(reply) or reply.question != query.question:
        return "mismatch"
    if reply.flags & dns.flags.TC:
        return "truncated"
    if reply.rcode() != dns.rcode.NOERROR:
        return dns.rcode.to_text(reply.rcode())
    question = query.question[0]
    answers = [rr.address for group in reply.answer
               if group.name == question.name and group.rdclass == question.rdclass
               and group.rdtype == question.rdtype for rr in group]
    return "ok" if answers == [expected] else "wrong-answer"


def measure(server, name, tcp, expected, timeout=2):
    query = dns.message.make_query(name, "A")
    ask = dns.query.tcp if tcp else dns.query.udp
    start = time.monotonic_ns()
    try:
        result = outcome(query, ask(query, server, timeout=timeout), expected)
    except (TimeoutError, dns.exception.Timeout):
        result = "timeout"
    except (OSError, EOFError, dns.exception.DNSException) as exc:
        result = type(exc).__name__
    return result, (time.monotonic_ns() - start) / 1e6


def summarize(samples):
    ok = sorted(ms for status, ms in samples if status == "ok")
    errors = collections.Counter(status for status, _ in samples if status != "ok")

    def percentile(p):
        return round(ok[math.ceil(p * len(ok)) - 1], 3) if ok else None

    return dict(received=len(ok), errors=dict(errors), p50_ms=percentile(.5),
                p95_ms=percentile(.95), max_ms=percentile(1))


def series(server, *, upstream=False):
    for tcp in (False, True):
        transport = "tcp" if tcp else "udp"
        for run in range(1, 4):
            samples = []
            for index in range(100):
                name = (f"sample-{transport}-{run}-{index}.series.test."
                        if upstream else "router.home.arpa.")
                samples.append(measure(server, name, tcp, "192.0.2.53" if upstream else server))
                time.sleep(.02)
            result = summarize(samples)
            print(json.dumps(dict(transport=transport, run=run, upstream=upstream, **result)),
                  flush=True)
            if result["received"] != 100:
                raise RuntimeError("DNS acceptance threshold missed")
