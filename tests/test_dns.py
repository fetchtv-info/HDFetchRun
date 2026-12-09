import struct
import unittest

from hdfi.dns import a_response, matches, parse_query, read_name


def build_query(name, qtype=1, qclass=1, txid=b"\x12\x34"):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return (txid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
            + q + struct.pack("!HH", qtype, qclass))


class ParseTests(unittest.TestCase):
    def test_round_trip(self):
        parts = parse_query(build_query("gen2.appcache.fetchtv.com.au"))
        self.assertIsNotNone(parts)
        _txid, _flags, qname, qtype, qclass, _q = parts
        self.assertEqual(qname, "gen2.appcache.fetchtv.com.au")
        self.assertEqual((qtype, qclass), (1, 1))

    def test_short_packet_rejected(self):
        self.assertIsNone(parse_query(b"\x00" * 4))

    def test_compression_rejected_for_questions(self):
        self.assertIsNone(parse_query(b"\x00" * 12 + b"\xc0\x0c" + b"\x00" * 4))

    def test_answer_carries_address(self):
        query = build_query("x.example")
        parts = parse_query(query)
        resp = a_response(parts, "10.1.1.205")
        self.assertEqual(resp[0:2], b"\x12\x34")
        self.assertEqual(struct.unpack("!H", resp[6:8])[0], 1)   # ancount
        self.assertEqual(resp[-4:], bytes([10, 1, 1, 205]))

    def test_non_a_question_gets_no_answer(self):
        parts = parse_query(build_query("x.example", qtype=28))
        resp = a_response(parts, "10.1.1.205")
        self.assertEqual(struct.unpack("!H", resp[6:8])[0], 0)

    def test_match_is_case_and_dot_tolerant(self):
        self.assertTrue(matches("Sui_Redirect_NoCache.Example.", ["*sui_redirect*"]))
        self.assertFalse(matches("api.fetchtv.com.au", ["*sui_redirect*"]))


class RelayTests(unittest.TestCase):
    def test_relay_sendto_uses_transport(self):
        from hdfi.cli import UpstreamRelay
        from hdfi.dns import Resolver
        sent = []

        class FakeTransport:
            def sendto(self, data, addr=None):
                sent.append(data)

        resolver = Resolver(None, "127.0.0.1")
        relay = UpstreamRelay(resolver)
        relay.connection_made(FakeTransport())
        relay.sendto(b"\x00\x01payload")
        self.assertEqual(sent, [b"\x00\x01payload"])

    def test_relay_without_transport_is_silent(self):
        from hdfi.cli import UpstreamRelay
        from hdfi.dns import Resolver
        relay = UpstreamRelay(Resolver(None, "127.0.0.1"))
        relay.sendto(b"x")          # must not raise
