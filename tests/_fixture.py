"""A synthetic hdfr bundle, for tests that only need *a* valid one."""
import hashlib
import io
import json
import tarfile


def write_bundle(path, version="0.9.1-test", tamper=None):
    files = {
        "install.sh": b"#!/bin/sh\n# HDFI_PROGRESS=1\n",
        "hdfrd": b"\x7fELF fake",
        "nxserver": b"#!/bin/sh\nexec ./nxserver.real\n",
    }
    fingerprints = {"play": {"path": "/usr/local/bin/nxserver/play", "md5": "a" * 32}}
    files["fingerprints.json"] = json.dumps(
        {"firmware": "3.7.12096", "kernel": "4.1.20-1.9", "files": fingerprints}).encode()
    files["nexus-abi.h"] = b"/* reference */\n"
    if tamper:
        files.update(tamper)
    manifest = {
        "format": 2,
        "project": "hdfr",
        "version": version,
        "built_utc": "2026-12-08T00:00:00+00:00",
        "firmware": "3.7.12096",
        "kernel": "4.1.20-1.9",
        "files": {n: {"md5": hashlib.md5(b).hexdigest(), "size": len(b)}
                  for n, b in files.items()},
        "fingerprints": fingerprints,
        "abi_header": "nexus-abi.h",
    }
    files["manifest.json"] = json.dumps(manifest).encode()
    with tarfile.open(path, "w:gz") as tar:
        for name, raw in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            info.mode = 0o755 if name in ("install.sh", "hdfrd", "nxserver") else 0o644
            tar.addfile(info, io.BytesIO(raw))
    return path
