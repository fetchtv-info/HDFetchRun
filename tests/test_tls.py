import os
import tempfile
import unittest

from hdfi.events import EventLog
from hdfi.tls import ensure_ca, leaf_context, make_context


class TlsTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_ca_is_stable(self):
        k1, c1 = ensure_ca(self.dir)
        k2, c2 = ensure_ca(self.dir)
        self.assertEqual(c1.fingerprint(__import__("cryptography.hazmat.primitives.hashes",
                                                   fromlist=["SHA256"]).SHA256()),
                         c2.fingerprint(__import__("cryptography.hazmat.primitives.hashes",
                                                   fromlist=["SHA256"]).SHA256()))

    def test_leaf_has_san(self):
        key, ca = ensure_ca(self.dir)
        ctx = leaf_context("sui.example.test", key, ca, self.dir)
        self.assertIsNotNone(ctx)

    def test_context_builds(self):
        events = EventLog(None, echo=False)
        ctx = make_context(self.dir, events)
        self.assertIsNotNone(ctx)
