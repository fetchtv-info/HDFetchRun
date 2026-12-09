"""Read and validate an hdfr bundle the operator hands to the installer.

The installer ships no payload of its own. It accepts a tarball built by hdfr's
tools/make_bundle.py, checks that it is what it claims to be, and serves those
bytes to the box unchanged.

Validation is deliberately shallow but not decorative: a truncated download, a
tarball from a different project, or a member whose hash disagrees with the
manifest is rejected here, at the operator's desk, rather than three minutes
later on the box.
"""
import hashlib
import io
import json
import os
import tarfile

from . import resources

MAX_BYTES = 64 << 20
REQUIRED = ("install.sh", "hdfrd")


class BundleError(Exception):
    """The file is not a usable hdfr bundle."""


class Bundle:
    def __init__(self, path, raw, files, manifest):
        self.path = path
        self.raw = raw
        self.md5 = hashlib.md5(raw).hexdigest()
        self.size = len(raw)
        self.files = files                       # name -> bytes, verified members
        self.manifest = manifest or {}
        self.version = self.manifest.get("version") or "unknown"
        self.built = self.manifest.get("built_utc") or ""
        self.fingerprints = self._fingerprints()
        self.abi_header = self.manifest.get("abi_header") if self.manifest else None

    def name(self):
        return os.path.basename(self.path)

    def _fingerprints(self):
        """name -> {path, md5}: from the manifest, else a sidecar, else nothing."""
        fp = self.manifest.get("fingerprints")
        if fp:
            return fp
        raw = self.files.get("fingerprints.json")
        if raw:
            try:
                return json.loads(raw).get("files", {})
            except ValueError:
                return {}
        return {}

    def gate(self):
        """The /__config fields the box-side bootstrap compares against."""
        if not self.fingerprints:
            return {}
        return {
            "fp": {k: v["md5"] for k, v in self.fingerprints.items()},
            "fp_paths": {k: v["path"] for k, v in self.fingerprints.items()},
            "firmware": self.manifest.get("firmware"),
            "kernel": self.manifest.get("kernel"),
        }

    def write_abi_header(self):
        """Save the bundle's reference header where the analyser can read it."""
        raw = self.files.get("nexus-abi.h")
        if not raw:
            return None
        path = os.path.join(resources.user_dir(), "nexus-abi.h")
        with open(path, "wb") as fh:
            fh.write(raw)
        return path

    def describe(self):
        return {"loaded": True, "name": self.name(), "size": self.size,
                "md5": self.md5, "version": self.version, "built": self.built,
                "firmware": self.manifest.get("firmware"),
                "gate": bool(self.fingerprints),
                "gate_files": len(self.fingerprints),
                "abi_header": bool(self.files.get("nexus-abi.h"))}


def _members(raw):
    files = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
            for info in tar:
                if not info.isfile():
                    continue
                name = info.name
                if name.startswith("/") or ".." in name.split("/") or "/" in name:
                    raise BundleError("refusing member with a path: %r" % name)
                fh = tar.extractfile(info)
                if fh is None:
                    continue
                files[name] = fh.read()
    except tarfile.TarError as exc:
        raise BundleError("not a tarball: %s" % exc) from exc
    return files


def load(path):
    """Validate a bundle file and return it. Raises BundleError with a reason."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        raise BundleError("cannot read %s: %s" % (path, exc)) from exc
    if not raw:
        raise BundleError("the file is empty")
    if len(raw) > MAX_BYTES:
        raise BundleError("the file is larger than %d MB" % (MAX_BYTES >> 20))

    files = _members(raw)
    missing = [n for n in REQUIRED if n not in files]
    if missing:
        raise BundleError("not an hdfr bundle: missing %s" % ", ".join(missing))

    manifest = None
    if "manifest.json" in files:
        try:
            manifest = json.loads(files["manifest.json"])
        except ValueError as exc:
            raise BundleError("manifest.json is not valid JSON: %s" % exc) from exc
        if manifest.get("project") not in (None, "hdfr"):
            raise BundleError("manifest says this is a %r bundle" % manifest.get("project"))
        for name, meta in (manifest.get("files") or {}).items():
            have = files.get(name)
            if have is None:
                raise BundleError("manifest lists %s but the tarball does not have it" % name)
            if hashlib.md5(have).hexdigest() != meta.get("md5"):
                raise BundleError("%s does not match its manifest hash (bundle damaged "
                                  "or edited)" % name)
    elif "MANIFEST.md5" in files:
        # Older bundles: no structured manifest, so no version to show.
        pass

    bundle = Bundle(path, raw, files, manifest)
    if not bundle.fingerprints:
        print("warning: %s carries no vendor fingerprints - the version gate is "
              "disabled" % os.path.basename(path), flush=True)
    return bundle


def save_upload(tmp_path, dest):
    """Move a validated upload into place, so a restart finds it again."""
    with open(tmp_path, "rb") as src, open(dest, "wb") as dst:
        dst.write(src.read())
    return dest


def default_path():
    """A bundle left beside the executable, or the last one uploaded."""
    for cand in (os.path.join(resources.user_dir(), "bundle.tar.gz"),):
        if os.path.exists(cand):
            return cand
    return None
