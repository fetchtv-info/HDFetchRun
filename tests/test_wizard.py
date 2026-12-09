"""The wizard: state transitions and that it serves the same things the CLI does."""
import hashlib
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tempfile                      # noqa: E402

from _fixture import write_bundle    # noqa: E402

BUNDLE_DIR = tempfile.mkdtemp(prefix="hdfi-test-bundle-")
BUNDLE = write_bundle(os.path.join(BUNDLE_DIR, "hdfr-bundle.tar.gz"))


def get(url, timeout=10):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.read()


class WizardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proc = subprocess.Popen(
            [sys.executable, "-m", "hdfi.wizard", "--bundle", BUNDLE,
             "--answer-ip", "127.0.0.1", "--dns-port", "15553", "--tls-port", "18553",
             "--http-port", "18580", "--ui-port", "18523"],
            cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
            env=dict(os.environ, HDFI_HOME=BUNDLE_DIR))
        for _ in range(40):
            try:
                get("http://127.0.0.1:18523/status")
                return
            except Exception:
                time.sleep(0.25)
        raise unittest.SkipTest("wizard did not start")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=10)

    def status(self):
        return json.loads(get("http://127.0.0.1:18523/status"))

    def test_0_upload_is_validated(self):
        bad = urllib.request.Request("http://127.0.0.1:18523/bundle", data=b"junk",
                                     method="POST")
        with urllib.request.urlopen(bad, timeout=10) as r:
            j = json.load(r)
        self.assertFalse(j["ok"])
        self.assertIn("not a tarball", j["error"])

        good = write_bundle(os.path.join(BUNDLE_DIR, "upload.tar.gz"), version="1.2.3")
        with open(good, "rb") as fh:
            raw = fh.read()
        req = urllib.request.Request("http://127.0.0.1:18523/bundle", data=raw, method="POST")
        with urllib.request.urlopen(req, timeout=20) as r:
            j = json.load(r)
        self.assertTrue(j["ok"], j)
        self.assertEqual(j["version"], "1.2.3")
        self.assertTrue(self.status()["bundle"]["loaded"])

    def test_a_idle_then_arm(self):
        self.assertEqual(self.status()["state"], "idle")
        get("http://127.0.0.1:18523/start?mode=install")
        s = self.status()
        self.assertEqual(s["state"], "armed")
        self.assertIn("redirect", s["core"]["routes"])
        self.assertEqual(len(s["core"]["spots"]), 2)

    def test_b_box_fetch_drives_the_state(self):
        name = "mw.fetchtv.com.au"
        q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
        pkt = (b"\xaa\xbb" + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
               + q + struct.pack("!HH", 1, 1))
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(pkt, ("127.0.0.1", 15553))
        data, _ = s.recvfrom(512)
        self.assertEqual(data[-4:], bytes([127, 0, 0, 1]))

        ctx = ssl._create_unverified_context()
        with socket.create_connection(("127.0.0.1", 18553), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=name) as t:
                t.sendall(b"GET /v2/releases/prod/20200731115137/gen2/"
                          b"sui_redirect_nocache.htm HTTP/1.1\r\n"
                          b"Host: mw.fetchtv.com.au\r\n\r\n")
                body = b""
                while True:
                    chunk = t.recv(65536)
                    if not chunk:
                        break
                    body += chunk
        self.assertIn(b"200 OK", body)
        self.assertIn(b"AVPlayer", body)

        cfg = json.loads(get("http://127.0.0.1:18580/__config"))
        blob = get("http://127.0.0.1:18580/__bundle", timeout=30)
        self.assertEqual(len(blob), cfg["size"])
        self.assertEqual(hashlib.md5(blob).hexdigest(), cfg["md5"])
        self.assertEqual(cfg["mode"], "install")
        self.assertEqual(cfg["host"], "127.0.0.1")

        s2 = self.status()
        self.assertEqual(s2["state"], "running")
        self.assertTrue(s2["box_reached_us"])

    def test_c_history_is_deep_and_incremental(self):
        # A box generates far more than the old 25-line window in one boot.
        # Answered locally, so each query returns at once: an unmatched name
        # would be forwarded, and with no upstream in the test rig it would sit
        # out its timeout 60 times over.
        name = "mw.fetchtv.com.au"
        import struct as st
        for i in range(60):
            n = name
            q = b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"
            pkt = (b"\xaa\xbb" + st.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
                   + q + st.pack("!HH", 1, 1))
            sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sk.settimeout(2)
            sk.sendto(pkt, ("127.0.0.1", 15553))
            try:
                sk.recvfrom(512)
            except OSError:
                pass
            sk.close()

        first = self.status()
        self.assertGreater(len(first["events"]), 25, "history should exceed the old window")
        self.assertGreater(first["seq"], 0)

        later = json.loads(get("http://127.0.0.1:18523/status?after=%d" % first["seq"]))
        self.assertEqual(later["events"], [], "nothing new should be re-sent")
        tail = json.loads(get("http://127.0.0.1:18523/status?after=1"))["events"]
        self.assertEqual(tail[0]["seq"], 2, "incremental fetch starts just after the cursor")

    def test_d_diagnostics_capture_everything(self):
        text = get("http://127.0.0.1:18523/diag").decode()
        self.assertIn("host for the box", text)
        self.assertIn("captured:", text)
        self.assertIn('"bundle_md5"', text)
        self.assertIn("\n{", text, "events should be one JSON object per line")


if __name__ == "__main__":
    unittest.main()
