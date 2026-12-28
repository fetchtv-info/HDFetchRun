"""Minimal DNS server: glob-matched overrides, everything else forwarded.

Log-only mode is the default elsewhere: with no overrides every query is
forwarded (or NXDOMAINed), so the installer can show the user what the box is
actually asking for before it answers anything.
"""
import asyncio
import fnmatch
import ipaddress
import struct

A, IN = 1, 1


def read_name(data, offset):
    labels, seen = [], set()
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return ".".join(labels), offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                return None, None
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if pointer in seen or pointer >= offset:
                return None, None
            seen.add(pointer)
            tail, _ = read_name(data, pointer)
            if tail is None:
                return None, None
            return ".".join(labels + ([tail] if tail else [])), offset + 2
        if length > 63 or offset + 1 + length > len(data):
            return None, None
        labels.append(data[offset + 1:offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    return ".".join(labels), offset


def parse_query(data):
    """Return (txid, flags, qname, qtype, qclass, question_bytes) or None."""
    if len(data) < 12:
        return None
    txid = data[0:2]
    flags = struct.unpack("!H", data[2:4])[0]
    qdcount = struct.unpack("!H", data[4:6])[0]
    if qdcount < 1:
        return None
    qname, end = read_name(data, 12)
    if not qname or end is None or end + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[end:end + 4])
    return txid, flags, qname, qtype, qclass, data[12:end + 4]


def a_response(query_parts, ip, ttl=60):
    txid, flags, qname, qtype, qclass, question = query_parts
    answer = b""
    ancount = 0
    if qtype == A and qclass == IN:
        answer = (b"\xc0\x0c" + struct.pack("!HHIH", A, IN, ttl, 4)
                  + ipaddress.IPv4Address(ip).packed)
        ancount = 1
    rd = flags & 0x0100
    return (txid + struct.pack("!HHHHH", 0x8000 | rd | 0x0080, 1, ancount, 0, 0)
            + question + answer)


def error_response(query_parts, rcode=2):
    """SERVFAIL/REFUSED reply, so a client fails fast instead of retrying."""
    txid, flags, _qname, _qtype, _qclass, question = query_parts
    rd = flags & 0x0100
    return (txid + struct.pack("!HHHHH", 0x8000 | rd | 0x0080 | rcode, 1, 0, 0, 0)
            + question)


def matches(name, patterns):
    """Case-insensitive glob match, tolerant of the trailing dot."""
    n = name.rstrip(".").lower()
    return any(fnmatch.fnmatch(n, p.rstrip(".").lower()) for p in patterns)


class Resolver(asyncio.DatagramProtocol):
    """Answers overrides locally; relays everything else to one upstream server."""

    def __init__(self, events, answer_ip, overrides=None, upstream=None, on_query=None):
        self.events = events
        # Called with the client address of every query: the DHCP race uses it
        # as proof that the box took our lease and is resolving through us.
        self.on_query = on_query
        self.answer_ip = answer_ip
        self.overrides = list(overrides or [])
        self.upstream = upstream
        self.transport = None
        self.relay = None
        self.pending = {}          # txid -> client addr
        self.served = 0
        self.forwarded = 0

    def connection_made(self, transport):
        self.transport = transport

    def attach_relay(self, relay_transport):
        self.relay = relay_transport

    def datagram_received(self, data, addr):
        parts = parse_query(data)
        if not parts:
            return
        txid, _flags, qname, qtype, _qclass, _q = parts
        override = matches(qname, self.overrides)
        self.events.log("dns", client=addr[0], qname=qname, qtype=qtype,
                        matched=override)
        if self.on_query is not None:
            try:
                self.on_query(addr[0])
            except Exception:      # noqa: BLE001 - a counter must not kill the server
                pass
        if override:
            self.served += 1
            self.transport.sendto(a_response(parts, self.answer_ip), addr)
            return
        if self.relay is None:
            # No upstream: say so. Silence looks like a dead server and makes
            # every client retry for seconds before giving up.
            self.transport.sendto(error_response(parts), addr)
            return
        self.forwarded += 1
        self.pending[txid] = addr
        self.relay.sendto(data)

    def relayed(self, data, _addr):
        """A reply from upstream: hand it back to whoever asked."""
        if len(data) < 2:
            return
        client = self.pending.pop(data[0:2], None)
        if client:
            self.transport.sendto(data, client)
