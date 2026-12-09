#!/usr/bin/env python3
"""Exercise the installer without a set-top box.

Two halves:

  static  - read payloads/install.htm and check the rules the box enforces:
            no pipe inside the staged bootstrap (a pipe truncates the write to
            zero), remove-before-write (open is O_APPEND), the per-run token,
            and the size assertion.

  live    - start hdfi on loopback, then behave like the box: resolve the
            spoofed name over UDP, fetch the injector over TLS with SNI, read
            /__config, download /__bundle over plain HTTP, check the md5, untar
            it and verify the files install.sh insists on.

    python3 tools/selftest.py
    python3 tools/selftest.py --bundle bundle.tar.gz
"""
import argparse
import hashlib
import io
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))        # so the selftest can import hdfi itself
PAYLOAD = ROOT / "payloads" / "install.htm"

fails = []


def check(ok, label, detail=""):
    print(("  PASS  " if ok else "  FAIL  ") + label + (("  " + detail) if detail and not ok else ""))
    if not ok:
        fails.append(label)


def static_checks():
    print("static: payload rules")
    src = PAYLOAD.read_text()

    # The bootstrap array is the shell text written to the box.
    m = re.search(r"return \[(.*?)\n    \]\.join\(NL\)", src, re.S)
    check(m is not None, "bootstrap array found")
    body = m.group(1) if m else ""
    strings = re.findall(r'"((?:[^"\\]|\\.)*)"', body)
    for s in strings:
        if "|" in s:
            check(False, "no pipe in staged bootstrap", "found: " + s.strip()[:60])
            break
    else:
        check(True, "no pipe in staged bootstrap")

    check("Ag_textFile_remove" in src, "removes the target before writing (open is O_APPEND)")
    check("stage=boot run=" in body, "progress carries a per-run token")
    check("wc -c <" in body, "reports the downloaded byte count")
    check("stage=md5_failed_have_" in body, "reports both hashes on mismatch")
    check("size mismatch" in src, "asserts the staged size")
    check("fingerprint_mismatch" in src, "hashes the vendor files before installing")
    check("fp_have_" in src, "reports the hashes it found")
    check("HDFR_FORCE" in src, "has an explicit override for a mismatched box")
    check("tftp -p" in src, "pushes play to the installer when hashes differ")
    check("FATAL_pipe" in src, "guards against a pipe at runtime")
    check('script + " . >> "' in src, "passes the stage dir to install.sh")
    # The box truncates a long URL mid-token, which lost whole stages.
    check('text.split("|")' in src, "sends one progress stage per request")


def dns_query(name, port):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    pkt = (b"\xaa\xbb" + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
           + q + struct.pack("!HH", 1, 1))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(pkt, ("127.0.0.1", port))
    data, _ = s.recvfrom(512)
    s.close()
    return data


def live_checks(bundle):
    print("live: as the box")
    tmp = tempfile.mkdtemp(prefix="hdfi-self-")
    ports = {"dns": 15353, "tls": 18443, "http": 18080}
    proc = subprocess.Popen(
        [sys.executable, "-m", "hdfi", "--bind", "127.0.0.1",
         "--dns-port", str(ports["dns"]), "--tls-port", str(ports["tls"]),
         "--http-port", str(ports["http"]), "--answer-ip", "127.0.0.1",
         "--plan", "install", "--bundle", str(bundle),
         "--cert-dir", os.path.join(tmp, "certs"),
         "--log", os.path.join(tmp, "events.jsonl"), "--seconds", "25"],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        time.sleep(1.5)

        data = dns_query("mw.fetchtv.com.au", ports["dns"])
        answer = data[-4:]
        check(answer == bytes([127, 0, 0, 1]), "DNS answers mw.fetchtv.com.au with the host",
              "got %s" % ".".join(str(b) for b in answer))

        ctx = ssl._create_unverified_context()
        url = "/v2/releases/prod/20200731115137/gen2/sui_redirect_nocache.htm"
        with socket.create_connection(("127.0.0.1", ports["tls"]), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="mw.fetchtv.com.au") as s:
                s.sendall(("GET %s HTTP/1.1\r\nHost: mw.fetchtv.com.au\r\n\r\n" % url).encode())
                body = b""
                while True:
                    c = s.recv(65536)
                    if not c:
                        break
                    body += c
        check(b"200 OK" in body, "injector served over TLS with a self-signed cert")
        check(b"text/html" in body, "served as text/html (a document, not script)")
        check(b"AVPlayer" in body, "injector uses the native bridge")

        with urllib.request.urlopen("http://127.0.0.1:%d/__config" % ports["http"], timeout=5) as r:
            cfg = json.load(r)
        check(cfg.get("mode") == "install", "/__config reports mode=install")
        check(cfg.get("host") == "127.0.0.1", "/__config reports the host the box should use")

        with urllib.request.urlopen("http://127.0.0.1:%d/__bundle" % ports["http"], timeout=30) as r:
            blob = r.read()
        got = hashlib.md5(blob).hexdigest()
        check(len(blob) == cfg["size"], "/__bundle length matches /__config",
              "%d vs %d" % (len(blob), cfg["size"]))
        check(got == cfg["md5"], "/__bundle md5 matches /__config", "%s vs %s" % (got, cfg["md5"]))

        path = os.path.join(tmp, "bundle.tgz")
        with open(path, "wb") as fh:
            fh.write(blob)
        with tarfile.open(path) as tar:
            names = set(tar.getnames())
            member = tar.extractfile("install.sh")
            inst = member.read().decode() if member else ""
        required = {"hdfrd", "hdpump", "install.sh", "uninstall.sh", "nxserver",
                    "app.js", "index.html", "ui.css", "config.json", "ca-bundle.pem",
                    "harden-localrc.sh", "MANIFEST.md5"}
        missing = required - names
        check(not missing, "bundle carries every file install.sh needs",
              "missing: %s" % ", ".join(sorted(missing)))
        check("HDFI_PROGRESS" in inst, "shipped install.sh reports progress (not a stale snapshot)")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def bundle_checks(bundle):
    """The validation an operator's file goes through before it is served."""
    print("bundle: validation")
    from hdfi import bundle as bundlelib
    b = bundlelib.load(str(bundle))
    check(b.size > 1_000_000, "bundle is a plausible size", "%d bytes" % b.size)
    check(b.version != "unknown", "bundle declares an hdfr version", b.version)
    check(bool(b.fingerprints), "bundle carries the vendor fingerprints",
          "%d entries" % len(b.fingerprints))
    check(b.gate().get("fp_paths") is not None, "gate paths come from the bundle")
    check(b.abi_header is not None, "bundle points at the ABI reference header")

    with tempfile.TemporaryDirectory() as tmp:
        not_a_bundle = os.path.join(tmp, "junk.tar.gz")
        with open(not_a_bundle, "wb") as fh:
            fh.write(b"this is not a tarball at all")
        try:
            bundlelib.load(not_a_bundle)
            check(False, "junk is rejected")
        except bundlelib.BundleError as exc:
            check(True, "junk is rejected", str(exc))

        # A tarball that is valid but is not hdfr's (no install.sh).
        wrong = os.path.join(tmp, "wrong.tar.gz")
        with tarfile.open(wrong, "w:gz") as tar:
            info = tarfile.TarInfo("readme.txt")
            info.size = 5
            tar.addfile(info, io.BytesIO(b"hello"))
        try:
            bundlelib.load(wrong)
            check(False, "a foreign tarball is rejected")
        except bundlelib.BundleError as exc:
            check("missing" in str(exc) or "not an hdfr" in str(exc),
                  "a foreign tarball is rejected", str(exc))


def find_bundle():
    """A bundle beside the repo, or hdfr's versioned release output."""
    for here in (ROOT, Path("..") / "hdfr-repo", Path.home() / "hdfr-repo"):
        for pat in ("hdfr-bundle*.tar.gz", "dist/hdfr-bundle*.tar.gz", "bundle.tar.gz"):
            hits = sorted(Path(here).glob(pat), key=lambda p: p.stat().st_mtime, reverse=True)
            if hits:
                return hits[0]
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", default=None,
                    help="hdfr release tarball (default: look for one near the repo)")
    ap.add_argument("--static-only", action="store_true")
    args = ap.parse_args()

    static_checks()
    if not args.static_only:
        bundle = Path(args.bundle) if args.bundle else find_bundle()
        if bundle is None or not bundle.exists():
            print("  SKIP  live checks: no bundle found (build one with hdfr's "
                  "tools/make_bundle.py, or pass --bundle)")
        else:
            bundle_checks(bundle)
            live_checks(bundle)

    print()
    if fails:
        print("FAILED: %s" % ", ".join(fails))
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
