"""With no upstream configured the resolver must fail fast, not stay silent."""
import struct
import unittest

from hdfi.dns import Resolver, error_response, parse_query


class _Events:
    def log(self, *a, **k):
        pass


class _Transport:
    def __init__(self):
        self.sent = []

    def sendto(self, data, addr):
        self.sent.append((data, addr))


def _query(name, qtype=1, txid=b"\x12\x34"):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return txid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


class NoUpstreamTest(unittest.TestCase):
    def setUp(self):
        self.r = Resolver(_Events(), "10.0.0.5", overrides=["mw.fetchtv.com.au"], upstream=None)
        self.r.transport = _Transport()

    def test_unmatched_gets_servfail(self):
        self.r.datagram_received(_query("google.com"), ("10.1.1.28", 1234))
        self.assertEqual(len(self.r.transport.sent), 1, "client must get an answer, not silence")
        data, addr = self.r.transport.sent[0]
        flags = struct.unpack("!H", data[2:4])[0]
        self.assertEqual(flags & 0x000F, 2, "rcode should be SERVFAIL")
        self.assertEqual(addr[0], "10.1.1.28")

    def test_matched_still_answers(self):
        self.r.datagram_received(_query("mw.fetchtv.com.au"), ("10.1.1.28", 1234))
        data, _ = self.r.transport.sent[0]
        self.assertEqual(struct.unpack("!H", data[2:4])[0] & 0x000F, 0)
        self.assertTrue(data.endswith(bytes([10, 0, 0, 5])))

    def test_error_response_shape(self):
        parts = parse_query(_query("example.com"))
        out = error_response(parts)
        self.assertEqual(out[0:2], b"\x12\x34")
        self.assertEqual(struct.unpack("!H", out[4:6])[0], 1)   # qdcount: question echoed
