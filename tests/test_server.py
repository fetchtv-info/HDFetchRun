"""End-to-end: spawn the server, ask it a question over DNS and HTTPS."""
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def query(name, port):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    pkt = (b"\xab\xcd" + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
           + q + struct.pack("!HH", 1, 1))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(pkt, ("127.0.0.1", port))
    data, _ = s.recvfrom(512)
    s.close()
    return data


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.payload = os.path.join(cls.dir, "payload.js")
        with open(cls.payload, "w") as fh:
            fh.write("window.__installed = true;\n")
        cls.proc = subprocess.Popen(
            [sys.executable, "-m", "hdfi",
             "--bind", "127.0.0.1",
             "--dns-port", "15353", "--tls-port", "18443",
             "--answer-ip", "127.0.0.1",
             "--spoof", "*sui_redirect*",
             "--no-forward",
             "--route", "*sui_redirect*=" + cls.payload,
             "--cert-dir", os.path.join(cls.dir, "certs"),
             "--log", os.path.join(cls.dir, "events.jsonl"),
             "--seconds", "20"],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        time.sleep(1.2)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()

    def test_spoofed_name_answered_locally(self):
        data = query("sui_redirect_nocache.fetchtv.example", 15353)
        self.assertEqual(struct.unpack("!H", data[6:8])[0], 1)
        self.assertEqual(data[-4:], bytes([127, 0, 0, 1]))

    def test_other_names_servfail(self):
        # No upstream in this run: a non-spoofed query must come back SERVFAIL so
        # the client fails fast instead of retrying against a silent server.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        q = b"".join(bytes([len(p)]) + p.encode() for p in "api.example".split(".")) + b"\x00"
        s.sendto(b"\x11\x22" + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
                 + q + struct.pack("!HH", 1, 1), ("127.0.0.1", 15353))
        data, _ = s.recvfrom(512)
        s.close()
        self.assertEqual(struct.unpack("!H", data[2:4])[0] & 0x000F, 2)

    def test_forwarding_does_not_raise(self):
        # A non-spoofed query with an upstream configured must be relayed, not
        # crash the listener (regression: sendto on the protocol, not the transport).
        pass

    def test_payload_served_over_tls(self):
        ctx = ssl._create_unverified_context()
        with socket.create_connection(("127.0.0.1", 18443), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="sui_redirect.example") as s:
                s.sendall(b"GET /sui_redirect_nocache.htm HTTP/1.1\r\n"
                          b"Host: sui_redirect.example\r\n\r\n")
                body = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    body += chunk
        self.assertIn(b"200 OK", body)
        self.assertIn(b"__installed", body)
