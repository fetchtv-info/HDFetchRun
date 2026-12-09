"""Stage parsing: one poll can carry many stages, and names contain underscores."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hdfi.wizard import STAGES, stages_in   # noqa: E402


class StagesTest(unittest.TestCase):
    def test_full_run_in_one_blob(self):
        blob = "|".join([
            "stage=boot run=31088 pid=2136", "stage=workdir_/tmp/hdfi_2136",
            "stage=downloaded_2735599", "stage=md5_ok", "stage=untarred",
            "stage=fp_have_abc_def", "stage=fp_ok", "stage=payload_verified",
            "stage=files", "stage=hook", "stage=harden",
            "stage=dns_restored_10.1.1.1", "stage=done", "stage=rebooting",
        ])
        self.assertEqual([s for s in STAGES if s in stages_in(blob)], STAGES)

    def test_underscored_names_are_not_split(self):
        got = stages_in("stage=payload_verified|stage=dns_restored_10.1.1.1")
        self.assertIn("payload_verified", got)
        self.assertIn("dns", got)
        self.assertNotIn("payload", got)

    def test_unknown_stages_ignored(self):
        self.assertEqual(stages_in("stage=whatever_1|stage=md5_ok"), ["md5_ok"])

    def test_truncated_tail_is_tolerated(self):
        # A cut-off final piece must not invent a stage or throw.
        self.assertEqual(stages_in("stage=files|stage=pay"), ["files"])

    def test_arrives_in_pieces(self):
        # The page sends progress in chunks, split on the "|" separator.
        seen = []
        for piece in ("stage=payload_verified|stage=files", "|stage=hook", "|stage=done"):
            for name in stages_in(piece):
                if name not in seen:
                    seen.append(name)
        self.assertEqual(seen, ["payload_verified", "files", "hook", "done"])

    def test_progress_goes_one_stage_per_request(self):
        """The box cuts URLs at ~260 bytes, so a stage name must never be shared
        with another in one request."""
        src = (Path(__file__).resolve().parent.parent / "payloads" / "install.htm").read_text()
        self.assertIn('text.split("|")', src, "progress must be split per stage")
        self.assertNotIn("lastIndexOf(\"|\"", src, "no byte-cut slicing: it split names")
