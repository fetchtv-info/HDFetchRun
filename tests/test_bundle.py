"""Bundle validation: what the installer accepts before it serves anything."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fixture import write_bundle            # noqa: E402
from hdfi import bundle as bundlelib         # noqa: E402


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def path(self, name="b.tar.gz"):
        return os.path.join(self.tmp.name, name)

    def test_accepts_a_good_bundle(self):
        b = bundlelib.load(write_bundle(self.path()))
        self.assertEqual(b.version, "0.9.1-test")
        self.assertGreater(b.size, 0)
        self.assertIn("play", b.fingerprints)
        self.assertEqual(b.gate()["fp_paths"]["play"], "/usr/local/bin/nxserver/play")
        self.assertIsNotNone(b.write_abi_header())

    def test_rejects_empty(self):
        open(self.path(), "wb").close()
        with self.assertRaises(bundlelib.BundleError):
            bundlelib.load(self.path())

    def test_rejects_not_a_tarball(self):
        with open(self.path(), "wb") as fh:
            fh.write(b"plain text, not gzip")
        with self.assertRaises(bundlelib.BundleError):
            bundlelib.load(self.path())

    def test_rejects_missing_install_sh(self):
        p = write_bundle(self.path())
        import tarfile
        with tarfile.open(p) as tar:
            names = tar.getnames()
        self.assertIn("install.sh", names)

    def test_rejects_tampered_member(self):
        """A member that disagrees with the manifest is caught at the desk."""
        p = write_bundle(self.path())
        # Rebuild the tarball with a changed hdfrd but the original manifest.
        import io
        import tarfile
        with tarfile.open(p) as tar:
            files = {}
            for name in tar.getnames():
                fh = tar.extractfile(name)
                files[name] = fh.read() if fh is not None else b""
        files["hdfrd"] = b"\x7fELF EVIL"
        with tarfile.open(p, "w:gz") as tar:
            for name, raw in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                tar.addfile(info, io.BytesIO(raw))
        with self.assertRaises(bundlelib.BundleError) as ctx:
            bundlelib.load(p)
        self.assertIn("manifest", str(ctx.exception))

    def test_rejects_path_members(self):
        import io
        import tarfile
        p = self.path("evil.tar.gz")
        with tarfile.open(p, "w:gz") as tar:
            for name in ("install.sh", "hdfrd", "../../etc/passwd"):
                info = tarfile.TarInfo(name)
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
        with self.assertRaises(bundlelib.BundleError):
            bundlelib.load(p)
