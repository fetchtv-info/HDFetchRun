"""The DWARF reader behind the version gate."""
import os
import unittest

from hdfi import abi

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REF = os.path.join(ROOT, "payloads", "nexus-abi.h")
PLAY = os.environ.get("HDFI_PLAY",
                      "/home/hermes/fetchtv/box2-artifacts/phoenixdvr-abi/play-6cc9ecee.bin")
TAKIN = "/home/hermes/HDFetchRun/takin.elf"

DRIFTED = """#define NxClient_JoinSettings_SIZE 316
#define NxClient_JoinSettings__name 0x0 /* 32 bytes */
#define NxClient_JoinSettings__mode 0x34 /* 4 bytes */
#define NxClient_JoinSettings__certificate 0x34 /* 260 bytes */
"""


@unittest.skipUnless(os.path.exists(PLAY), "vendor play binary not available")
class AbiTest(unittest.TestCase):
    def test_known_good_is_identical(self):
        r = abi.analyse(PLAY, REF)
        self.assertTrue(r["ok"], r["summary"])
        self.assertEqual(r["common"], 17)
        self.assertEqual(r["members"], 130)

    def test_drift_is_reported(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".h", delete=False) as fh:
            fh.write(DRIFTED)
            path = fh.name
        try:
            r = abi.analyse(PLAY, path)
        finally:
            os.unlink(path)
        self.assertFalse(r["ok"])
        joined = "\n".join(r["hard"])
        self.assertIn("NxClient_JoinSettings", joined)
        self.assertIn("316 -> 312", joined)
        self.assertIn("0x34 -> 0x30", joined)

    def test_emit_roundtrip(self):
        types = abi.read_elf(PLAY)
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".h", delete=False) as fh:
            fh.write(abi.emit(types))
            path = fh.name
        try:
            back = abi.read_header(path)
        finally:
            os.unlink(path)
        self.assertEqual(set(back), set(types))
        for name in types:
            self.assertEqual(back[name]["size"], types[name]["size"], name)


class NoDwarfTest(unittest.TestCase):
    @unittest.skipUnless(os.path.exists(TAKIN), "takin.elf not available")
    def test_stripped_binary_is_an_error_not_a_diff(self):
        # Either "no DWARF at all" or "DWARF without struct types" is correct;
        # what matters is that it is an error, not seventeen phantom diffs.
        with self.assertRaises((ValueError, abi.NoTypes)):
            abi.analyse(TAKIN, REF)


if __name__ == "__main__":
    unittest.main()
