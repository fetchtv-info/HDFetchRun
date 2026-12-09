"""The dns1 restore step, run from the shipped shell text.

Both boot scripts carry the same block; it is extracted from install.sh and run
against a temporary ini file, so the test fails if the real code changes.
"""
import os
import re
import subprocess
import tempfile
import unittest

# The boot scripts live in the sibling hdfr repo (they ship inside the bundle).
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.normpath(os.path.join(ROOT, "..", "hdfr-repo", "hdfr", "boot", "install.sh"))


def extract_block(path):
    with open(path) as fh:
        text = fh.read()
    start = text.index("INSTALLER=${HDFI_RESTORE_DNS:-}")
    # the block ends at the first line that is exactly "fi" after it
    m = re.search(r"^fi$", text[start:], re.M)
    assert m is not None, "restore block not found in " + path
    return text[start:start + m.end()]


@unittest.skipUnless(os.path.exists(SCRIPT), "hdfr repo not checked out next to the installer")
class RestoreDnsTest(unittest.TestCase):
    def run_block(self, ini, env_extra):
        block = extract_block(SCRIPT)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "net.ini")
            with open(path, "w") as fh:
                fh.write(ini)
            prog = os.path.join(tmp, "progress.txt")
            script = "progress() { echo \"$*\" >> %s; }\n%s\n" % (prog, block)
            spath = os.path.join(tmp, "block.sh")
            with open(spath, "w") as fh:
                fh.write(script)
            env = dict(os.environ, HDFI_PROGRESS=prog, HDFI_NET_INI=path)
            env.pop("HDFI_RESTORE_DNS", None)
            env.pop("HDFI_RESTORE_DNS_TO", None)
            env.update(env_extra)
            r = subprocess.run(["sh", spath], env=env, capture_output=True, text=True)
            with open(path) as fh:
                out = fh.read()
            progress = ""
            if os.path.exists(prog):
                with open(prog) as fh:
                    progress = fh.read()
            return out, progress, r

    INI = "gate_address=10.1.1.1\ndns1=10.1.1.146\ndns2=8.8.8.8\n"

    def test_prefers_the_installers_upstream(self):
        out, prog, r = self.run_block(self.INI, {"HDFI_RESTORE_DNS": "10.1.1.146",
                                                 "HDFI_RESTORE_DNS_TO": "10.1.1.53"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("dns1=10.1.1.53", out)
        self.assertIn("dns_restored_10.1.1.53", prog)

    def test_falls_back_to_the_gateway(self):
        out, prog, r = self.run_block(self.INI, {"HDFI_RESTORE_DNS": "10.1.1.146"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("dns1=10.1.1.1", out)
        self.assertIn("dns_restored_10.1.1.1", prog)

    def test_leaves_foreign_dns_alone(self):
        ini = "gate_address=10.1.1.1\ndns1=9.9.9.9\n"
        out, prog, r = self.run_block(ini, {"HDFI_RESTORE_DNS": "10.1.1.146",
                                            "HDFI_RESTORE_DNS_TO": "10.1.1.53"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("dns1=9.9.9.9", out)
        self.assertNotIn("dns_restored", prog)
