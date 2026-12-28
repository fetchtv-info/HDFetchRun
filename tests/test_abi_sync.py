"""The installer's DWARF reader must match hdfr's canonical tool.

hdfr owns tools/nexus_abi.py and the header it generates; the installer carries
a copy because it has to diff a `play` the box pushes at run time. Two copies
that disagree would mean the gate rejects a box using one set of layouts and the
documented tool reports another, so compare their behaviour directly.
"""
import importlib.util
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hdfi import abi as hdfi_abi            # noqa: E402

HDFR = ROOT.parent / "hdfr-repo"
TOOL = HDFR / "tools" / "nexus_abi.py"
HEADER = HDFR / "hdfr" / "vendor" / "nexus-abi.h"
PLAY = Path(os.path.expanduser("~/.hdfi/collected/play.bin"))


def load_tool():
    spec = importlib.util.spec_from_file_location("nexus_abi_tool", TOOL)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(TOOL.exists(), "hdfr repo not checked out next to the installer")
class ToolCopyTest(unittest.TestCase):
    def setUp(self):
        self.tool = load_tool()

    def test_emits_the_same_text(self):
        types = {"S": {"size": 12, "members": [("a", 0, 4), ("b", 4, 8)]}}
        self.assertEqual(self.tool.emit(types), hdfi_abi.emit(types))

    def test_reads_the_reference_header_the_same_way(self):
        if not HEADER.exists():
            self.skipTest("no vendored header")
        self.assertEqual(self.tool.read_header(str(HEADER)),
                         hdfi_abi.read_header(str(HEADER)))

    def test_same_layouts_from_a_real_binary(self):
        if not PLAY.exists():
            self.skipTest("no collected play.bin")
        theirs = self.tool.read_elf(str(PLAY))
        ours = hdfi_abi.read_elf(str(PLAY))
        self.assertEqual(theirs, ours)
        self.assertEqual(self.tool.emit(theirs), hdfi_abi.emit(ours))
