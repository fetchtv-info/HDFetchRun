"""Guided installer: a local web UI over the same servers the CLI uses.

    sudo python3 -m hdfi.wizard --bundle bundle.tar.gz

Serves http://127.0.0.1:8123 and drives the install in stages. Nothing in here
decides *what* to serve - that is core.py - so a wizard run and a command-line
run behave identically.
"""
import argparse
import asyncio
import json
import os
import sys
import urllib.parse
from typing import Callable, Optional

from . import abi, bundle as bundlelib, resources, tftp
from .cli import build_parser
from .core import Core, lan_ip
from .events import EventLog
from .version import BANNER, REVISION, VERSION

WEB = resources.asset("hdfi", "web")

STAGES = ["boot", "downloaded", "md5_ok", "untarred", "payload_verified", "files",
          "hook", "harden", "dns", "done", "rebooting"]


def stages_in(text, stages=None):
    """Stage names in a progress blob, in the order they were reported.

    Matches the longest known name, so payload_verified is not read as
    "payload" and dns_restored_10.1.1.1 resolves to dns.
    """
    stages = stages or STAGES
    found = []
    for part in (text or "").replace("|", "\n").split("\n"):
        part = part.strip()
        if not part.startswith("stage="):
            continue
        raw = part[6:].split(" ")[0]
        for name in sorted(stages, key=len, reverse=True):
            if raw == name or raw.startswith(name + "_"):
                if name not in found:
                    found.append(name)
                break
    return found


def _decode(target):
    """Pull the interesting fields out of a beacon path."""
    if "?" not in target:
        return {}
    q = urllib.parse.parse_qs(target.split("?", 1)[1])
    return {k: v[0] for k, v in q.items()}


class Wizard:
    def __init__(self, args):
        self.args = args
        self.state = "idle"
        self.core = None
        self.events = EventLog(os.path.join(resources.user_dir(),
                                            "wizard-events.jsonl"), echo=False)
        self.bundle = None
        self.upload_error = ""
        path = args.bundle or bundlelib.default_path()
        if path:
            try:
                self.bundle = bundlelib.load(path)
            except bundlelib.BundleError as exc:
                self.upload_error = str(exc)
                print("bundle rejected: %s" % exc, flush=True)
        self.note = ""
        # Set by the launcher: close the window, or stop the loop in browser mode.
        self.on_quit: Optional[Callable[[], None]] = None
        self.tftp = None
        self.abi: Optional[dict] = None          # result of analysing a pulled `play`
        self.abi_header: Optional[str] = None    # where the recovered header was written
        self.collected: Optional[str] = None

    def request_quit(self):
        """Stop the UI and the servers: closing the window is the only exit."""
        if self.on_quit is not None:
            self.on_quit()

    # -- actions ---------------------------------------------------------
    def set_bundle(self, path):
        """Validate a freshly uploaded bundle and make it the one we serve."""
        b = bundlelib.load(path)                       # raises BundleError
        self.bundle = b
        self.upload_error = ""
        self.events.log("bundle", name=b.name(), version=b.version, md5=b.md5,
                        size=b.size, gate=bool(b.fingerprints))
        return b

    async def start(self, mode):
        if mode != "listen" and self.bundle is None:
            self.note = "choose an hdfr bundle first - the installer carries none of its own"
            return {"ok": False, "state": self.state, "error": self.note}
        if self.core is not None:
            await self.stop()
        a = argparse.Namespace(**vars(self.args))
        a.log = None
        if mode == "listen":
            a.plan, a.bundle, a.spoof = None, None, []
            a.http_port = a.http_port or 80
            self.state = "listening"
        else:
            a.bundle = self.bundle
            a.plan = mode                      # install | uninstall
            a.spoof = ["mw.fetchtv.com.au"] if mode == "install" else []
            a.http_port = a.http_port or 80
            self.state = "armed"
        self.note = ""
        if not a.upstream:
            self.note = ("no upstream DNS: only the spoofed names resolve, everything "
                         "else gets SERVFAIL (set --upstream to forward)")
        if mode == "install":
            # A mismatched box pushes `play` here before the install is refused.
            try:
                self.tftp = await tftp.TftpServer(
                    "0.0.0.0", 6969, os.path.join(resources.user_dir(), "collected"),
                    self._on_upload).start()
                self.events.log("tftp", port=6969,
                                dir=os.path.join(resources.user_dir(), "collected"))
            except OSError as exc:
                self.tftp = None
                self.events.log("tftp_failed", error=str(exc))
                print("tftp unavailable (%s): play cannot be collected" % exc, flush=True)
        self.core = Core(a, self.events, on_hit=self._on_hit)
        for attempt in range(5):
            try:
                await self.core.start()
                break
            except OSError as exc:
                if attempt == 4:
                    self.core = None
                    self.state = "idle"
                    self.note = "port still in use: %s" % exc
                    return {"ok": False, "state": self.state, "error": self.note}
                self.core = Core(a, self.events, on_hit=self._on_hit)
                await asyncio.sleep(0.3)
        return {"ok": True, "state": self.state}

    async def stop(self):
        if self.tftp is not None:
            self.tftp.stop()
            self.tftp = None
        if self.core is not None:
            await self.core.stop()
            self.core = None
        self.state = "idle"
        return {"ok": True, "state": self.state}

    def _on_upload(self, path, name, why):
        """Called when the box finishes pushing a file (or gives up)."""
        self.events.log("upload", name=name, path=path, error=why)
        if not path:
            self.note = "the box tried to send play but the transfer failed (%s)" % why
            self.state = "refused"
            return
        self.collected = path
        ref = (self.bundle.write_abi_header() if self.bundle else None) \
            or resources.asset("payloads", "nexus-abi.h")
        try:
            result = abi.analyse(path, ref)
        except ImportError as exc:                # pyelftools not bundled
            self.abi = {"ok": None, "summary": "cannot analyse play: %s" % exc,
                        "header": None}
            self.state = "refused"
            self.note = "play collected, but the analyser is missing pyelftools"
            return
        except ValueError as exc:                 # no .debug_info
            self.abi = {"ok": None, "summary": str(exc), "header": None}
            self.state = "refused"
            self.note = "play collected but has no DWARF: %s" % exc
            return
        except abi.NoTypes:
            self.abi = {"ok": None, "summary": "no struct types in DWARF", "header": None}
            self.state = "refused"
            return
        self.abi = result
        digest = os.path.basename(path)
        try:
            import hashlib
            with open(path, "rb") as fh:
                digest = hashlib.md5(fh.read()).hexdigest()[:12]
        except OSError:
            pass
        out = os.path.join(resources.user_dir(), "nexus-abi-%s.h" % digest)
        try:
            with open(out, "w") as fh:
                fh.write(result["header"])
            self.abi_header = out
        except OSError as exc:
            print("could not write the recovered header: %s" % exc, flush=True)
        self.note = result["summary"]
        self.state = "analysed"

    def _on_hit(self, route, target):
        if route.name == "redirect":
            self.state = "running"
        elif route.name == "appcache":
            self.state = "cache-reset"
            self.note = "Cache reset served. Reboot the box; it will ask for sui_redirect next boot."

    # -- status ----------------------------------------------------------
    def status(self, after=0):
        """Events newer than `after` (a seq number), so a poller can follow along.

        after=0 means "everything you have", capped at the newest 1000.
        """
        recs = [r for r in self.events.ring if (r.get("seq") or 0) > after]
        if after == 0:
            recs = recs[-1000:]
        stages, saw = [], {}
        for rec in self.events.ring:
            if rec.get("kind") != "http":
                continue
            target = rec.get("target") or ""
            if rec.get("route") in ("redirect", "appcache", "bundle", "config"):
                saw[rec["route"]] = True
            if "/__inst" in target:
                f = _decode(target)
                if "progress" in f:
                    for name in stages_in(f["progress"]):
                        if name not in stages:
                            stages.append(name)
                if f.get("finished"):
                    self.state = "done" if f["finished"] == "done" else "failed"
                if "progress" in f:
                    text = f["progress"]
                    for flag in ("fingerprint_mismatch", "fp_refused", "fp_forced",
                                 "fp_ok", "fp_collect_rc_"):
                        if flag in text:
                            saw[flag] = True
                    if "fingerprint_mismatch" in text and self.state != "analysed":
                        self.state = "refused"
                        self.note = ("the box's vendor files differ from the known-good set; "
                                     "collecting play to find out how")
                    if "fp_refused" in text:
                        self.state = "refused"
                        self.note = self.note or ("refused: vendor files differ "
                                                  "(set HDFR_FORCE=1 on the box to override)")
                for key in ("ver", "serial", "config", "ping_ret", "stage_err"):
                    if key in f:
                        saw[key] = f[key]
        core = self.core.status() if self.core else {}
        return {
            "banner": BANNER,
            "state": self.state,
            "note": self.note,
            "host": self.args.answer_ip,
            "box_reached_us": bool(saw.get("redirect") or saw.get("appcache")),
            "saw": saw,
            "stages": [s for s in STAGES if s in stages],
            "core": core,
            "abi": ({"ok": self.abi["ok"], "summary": self.abi["summary"]}
                    if self.abi else None),
            "abi_header": self.abi_header,
            "collected": self.collected,
            "bundle": (self.bundle.describe() if self.bundle
                       else {"loaded": False, "error": self.upload_error}),
            "seq": self.events.seq,
            "events": [{"seq": r.get("seq"), "kind": r.get("kind"), "t": r.get("t_utc"),
                        "target": r.get("target") or r.get("qname") or "",
                        "route": r.get("route"), "matched": r.get("matched"),
                        "bytes": r.get("bytes"), "name": r.get("name"),
                        "dns": r.get("dns"), "tls": r.get("tls"), "http": r.get("http")}
                       for r in recs],
        }

    def diagnostic_text(self):
        """Everything needed to work out what happened, as one copyable blob."""
        out = [BANNER, "host for the box: %s" % self.args.answer_ip,
               "state: %s" % self.state, "note: %s" % (self.note or "-"),
               "core: %s" % json.dumps(self.core.status() if self.core else {}),
               "captured: %d events" % len(self.events.ring),
               "collected: %s" % (self.collected or "-"),
               "abi: %s" % (self.abi["summary"] if self.abi else "-"),
               "abi header: %s" % (self.abi_header or "-"), "---"]
        for rec in self.events.ring:
            out.append(json.dumps(rec, sort_keys=True))
        return "\n".join(out) + "\n"


def open_log_folder():
    """Open the data folder in the OS file manager (the UI's "Log folder")."""
    path = resources.user_dir()
    try:
        if sys.platform.startswith("win"):
            os.startfile(path)          # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            import subprocess
            subprocess.Popen(["open", path])
        else:
            import subprocess
            subprocess.Popen(["xdg-open", path])
        return {"ok": True, "path": path}
    except Exception as exc:      # noqa: BLE001
        return {"ok": False, "path": path, "error": str(exc)}


async def reply(wizard, path, mode, after=0):
    """Return (body, content_type, code) for one request."""
    if path == "/status":
        return json.dumps(wizard.status(after)).encode(), "application/json", 200
    if path == "/diag":
        return wizard.diagnostic_text().encode(), "text/plain; charset=utf-8", 200
    if path == "/start" and mode in ("listen", "install", "uninstall"):
        return json.dumps(await wizard.start(mode)).encode(), "application/json", 200
    if path == "/stop":
        return json.dumps(await wizard.stop()).encode(), "application/json", 200
    if path == "/openlog":
        return json.dumps(open_log_folder()).encode(), "application/json", 200
    if path == "/quit":
        # Reply first, then tear down: the browser needs the response to land.
        asyncio.get_running_loop().call_later(0.2, wizard.request_quit)
        return b'{"ok": true}', "application/json", 200
    if path in ("/", "/index.html", "/app.js", "/style.css"):
        fname = "index.html" if path in ("/", "/index.html") else path[1:]
        with open(os.path.join(WEB, fname), "rb") as fh:
            body = fh.read()
        ctype = {"index.html": "text/html", "app.js": "application/javascript",
                 "style.css": "text/css"}[fname]
        return body, ctype, 200
    return b"not found", "text/plain", 404


async def _write(writer, body, ctype, code):
    writer.write(("HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n"
                  "Connection: close\r\nCache-Control: no-store\r\n\r\n"
                  % (code, "OK" if code == 200 else "ERR", ctype, len(body))).encode() + body)
    try:
        await writer.drain()
    except Exception:      # noqa: BLE001
        pass
    writer.close()


async def _receive_bundle(reader, writer, wizard, size):
    """An hdfr bundle posted by the operator's browser (loopback only)."""
    if size <= 0 or size > bundlelib.MAX_BYTES:
        body = json.dumps({"ok": False, "error": "bundle must be 1 byte to %d MB"
                                                % (bundlelib.MAX_BYTES >> 20)})
        await _write(writer, body.encode(), "application/json", 200)
        return
    raw = await reader.readexactly(size)
    tmp = os.path.join(resources.user_dir(), "upload.tmp")
    with open(tmp, "wb") as fh:
        fh.write(raw)
    try:
        b = wizard.set_bundle(tmp)
    except bundlelib.BundleError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        await _write(writer, json.dumps({"ok": False, "error": str(exc)}).encode(),
                     "application/json", 200)
        return
    # Keep the last good one, so a restart does not need a re-upload.
    dest = os.path.join(resources.user_dir(), "bundle.tar.gz")
    os.replace(tmp, dest)
    b.path = dest                          # report the name it will have after a restart
    await _write(writer, json.dumps({"ok": True, **b.describe()}).encode(),
                 "application/json", 200)


async def handle(reader, writer, wizard):
    try:
        head = await reader.readuntil(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        method, target = lines[0].split(" ")[:2]
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, _, val = line.partition(":")
                headers[key.strip().lower()] = val.strip()
    except Exception:      # noqa: BLE001 - client hung up or sent garbage
        writer.close()
        return
    if method == "POST" and target.split("?")[0] == "/bundle":
        try:
            size = int(headers.get("content-length", "0"))
        except ValueError:
            size = 0
        try:
            await _receive_bundle(reader, writer, wizard, size)
        except Exception as exc:               # noqa: BLE001
            await _write(writer, json.dumps({"ok": False, "error": str(exc)}).encode(),
                         "application/json", 500)
        return
    path, _, query = target.partition("?")
    q = urllib.parse.parse_qs(query)
    mode = (q.get("mode") or [""])[0]
    try:
        after = int((q.get("after") or ["0"])[0])
    except ValueError:
        after = 0
    try:
        body, ctype, code = await reply(wizard, path, mode, after)
    except Exception as exc:                   # noqa: BLE001 - never drop the reply
        body, ctype, code = (json.dumps({"ok": False, "error": str(exc)}).encode(),
                             "application/json", 500)
    await _write(writer, body, ctype, code)


async def run(args):
    wizard = Wizard(args)
    server = await asyncio.start_server(
        lambda r, w: handle(r, w, wizard), "127.0.0.1", args.ui_port)
    print(BANNER, flush=True)
    print("wizard on http://127.0.0.1:%d  (host for the box: %s)" % (args.ui_port, args.answer_ip),
          flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        await wizard.stop()
        server.close()


def main(argv=None):
    ap = build_parser()
    ap.prog = "hdfi.wizard"
    ap.add_argument("--ui-port", type=int, default=8123)
    args = ap.parse_args(argv)
    if args.answer_ip in (None, "", "192.168.1.10"):
        args.answer_ip = lan_ip()
    if not args.upstream and not args.no_forward:
        from .cli import system_upstream
        args.upstream = system_upstream()
    args.log = None
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
