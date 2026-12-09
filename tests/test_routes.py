import os
import tempfile
import unittest

from hdfi.http import Route, Router


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "payload.js")
        open(self.path, "w").write("1;")

    def test_matches_host_and_path(self):
        r = Route("*sui_redirect*", self.path)
        self.assertTrue(r.matches("10.1.1.205", "/sui_redirect_nocache.htm"))
        self.assertTrue(r.matches("cdn.fetchtv.com.au", "/x/sui_redirect"))
        self.assertFalse(r.matches("cdn.fetchtv.com.au", "/app.js"))

    def test_resolve_prefers_first_match(self):
        a = Route("*appcache*", self.path)
        b = Route("*", self.path)
        router = Router([a, b])
        self.assertIs(router.resolve("h", "/gen2.appcache"), a)
        self.assertIs(router.resolve("h", "/anything"), b)
        self.assertIsNone(Router([a]).resolve("h", "/other"))
