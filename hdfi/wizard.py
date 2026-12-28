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
import time
import urllib.parse
from typing import Callable, Optional

from . import abi, bundle as bundlelib, dhcp, resources, tftp, win
from .cli import build_parser
from .core import Core, lan_ip
from .events import EventLog
from .version import BANNER, REVISION, VERSION

WEB = resources.asset("hdfi", "web")

STAGES = ["boot", "downloaded", "md5_ok", "untarred", "payload_verified", "files",
          "hook", "harden", "dns", "done", "rebooting"]

# States in which the DHCP race, not the box's beacons, decides what to show:
# nothing is being served yet, so the only question is whether the box came to us.
DHCP_AWARE = ("dhcp-test", "armed")


def race_view(install_state, note, race):
    """Fold the DHCP race into the wizard's state.

    Once the box is fetching, its own beacons decide the state; before that the
    race is the only thing that knows whether it ever showed up.
    """
    if not race or install_state not in DHCP_AWARE:
        return install_state, note
    s = race.get("state")
    if s == "lost":
        return "dhcp-lost", race.get("note") or note
    if s == "timeout":
        return "dhcp-timeout", race.get("note") or note
    if s in ("won", "ok"):
        # In DNS mode "armed" is the truth; in DHCP test mode winning the lease
        # is the result the operator asked for.
        return ("dhcp-won" if install_state == "dhcp-test" else install_state,
                race.get("note") or note)
    if s in ("released", "offering"):
        return install_state, race.get("note") or note
    return install_state, note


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


# Fields the Events pane draws. One place, so a new event kind that forgets to
# list its payload shows up as "undefined" in exactly one file.
EVENT_FIELDS = ("route", "matched", "bytes", "name", "dns", "tls", "http",
                # DHCP / operation
                "mode", "mac", "offer", "lease", "server", "server_id", "client",
                "requested", "error", "note", "rule", "rc", "preack", "seconds",
                "gateway", "mask", "source", "ms", "asked", "losses", "given",
                "using", "client_id", "mtype", "xid", "ciaddr", "yiaddr", "opts",
                "head_hex", "opts_hex", "sample", "probed", "busy", "arp", "label",
                "any_fetch", "tries", "ip", "device", "label")


def _event(rec):
    out = {"seq": rec.get("seq"), "kind": rec.get("kind"), "t": rec.get("t_utc"),
           "target": rec.get("target") or rec.get("qname") or ""}
    for key in EVENT_FIELDS:
        if key in rec:
            out[key] = rec[key]
    return out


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
        # OPERATION: dns means the operator points the box at us by hand; dhcp
        # means we answer its DHCP so it learns our DNS address by itself.
        # DHCP is the default: it needs no typing on the box and wins often
        # enough that the manual path is the fallback, not the other way round.
        self.op_mode = "dhcp"
        self.mac = ""            # normalised, empty until a valid address is typed
        self.mac_raw = ""
        self.mac_error = ""
        # "Any Fetch MAC Address": answer any box that is in FetchTV's OUI and
        # names itself in option 61, instead of only the MAC typed above.
        self.any_mac = True
        self.selected = ""       # MAC picked from the discovered boxes
        self.boxes = {}          # mac -> discovered Fetch box, stored and live
        self.boxes_path = os.path.join(resources.user_dir(), "boxes.json")
        self._load_boxes()
        # Set by the launcher: close the window, or stop the loop in browser mode.
        self.on_quit: Optional[Callable[[], None]] = None
        self.tftp = None
        self.abi: Optional[dict] = None          # result of analysing a pulled `play`
        self.abi_header: Optional[str] = None    # where the recovered header was written
        self.collected: Optional[str] = None

    # -- discovered boxes ---------------------------------------------------
    def _load_boxes(self):
        """Boxes found on earlier runs, so they can be offered as targets."""
        try:
            with open(self.boxes_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return
        for rec in (data.get("boxes") or []):
            try:
                mac = dhcp.mac_text(dhcp.mac_bytes(rec.get("mac")))
            except (ValueError, AttributeError, TypeError):
                continue
            self.boxes[mac] = {"mac": mac, "model": rec.get("model") or "M6xxT",
                               "label": rec.get("label") or "%s %s" % (rec.get("model") or "M6xxT", mac),
                               "client_id": rec.get("client_id") or "",
                               "ip": rec.get("ip"),
                               "first_seen": rec.get("first_seen"),
                               "last_seen": rec.get("last_seen"),
                               "seen": False}

    def _save_boxes(self):
        try:
            os.makedirs(os.path.dirname(self.boxes_path), exist_ok=True)
            tmp = self.boxes_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"boxes": sorted(self.boxes.values(),
                                           key=lambda b: -(b.get("last_seen") or 0))},
                          fh, indent=1, sort_keys=True)
            os.replace(tmp, self.boxes_path)
        except OSError as exc:
            self.events.log("boxes_save_failed", error=str(exc), path=self.boxes_path)

    def _sync_boxes(self, race):
        """Fold what the race has found into the stored list and persist it."""
        if not race:
            return
        changed = False
        for mac, b in {x["mac"]: x for x in (race.get("boxes") or [])}.items():
            cur = self.boxes.get(mac)
            if cur is None:
                self.boxes[mac] = {
                    "mac": mac, "model": b.get("model") or "M6xxT",
                    "label": b.get("label") or mac,
                    "client_id": b.get("client_id") or "",
                    "ip": b.get("ip"),
                    "first_seen": b.get("first_seen") or time.time(),
                    "last_seen": b.get("last_seen") or time.time(), "seen": True}
                changed = True
                continue
            for key in ("model", "label", "client_id", "ip"):
                if b.get(key) and cur.get(key) != b.get(key):
                    cur[key] = b[key]
                    changed = True
            if b.get("last_seen") and (cur.get("last_seen") or 0) != b["last_seen"]:
                cur["last_seen"] = b["last_seen"]
                changed = True
            if not cur.get("seen"):
                cur["seen"] = True
                changed = True
        if changed:
            self._save_boxes()

    def select_box(self, mac):
        """Make a discovered box the install target."""
        try:
            m = dhcp.mac_text(dhcp.mac_bytes(mac))
        except (ValueError, AttributeError, TypeError):
            return {"ok": False, "error": "not a MAC address"}
        self.selected = m
        self.mac = m
        self.mac_raw = m
        self.mac_error = ""
        self.events.log("select", mac=m, label=(self.boxes.get(m, {}).get("label") or ""))
        return {"ok": True, "selected": m, "state": self.state}

    def forget_boxes(self):
        """Forget the stored boxes (the live list restarts empty too)."""
        was = len(self.boxes)
        self.boxes = {}
        self._save_boxes()
        if self.core is not None and self.core.race is not None:
            self.core.race.forget()
        if self.selected and self.selected not in self.boxes:
            self.selected = ""
        self.events.log("forget", boxes=was)
        return {"ok": True, "boxes": 0, "state": self.state}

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

    def set_operation(self, mode, mac=None, any_mac=None):
        """Choose DNS or DHCP mode, remember the MAC, and the "any Fetch" switch.

        A half-typed MAC is stored as text with an error rather than rejected
        outright: the UI sends this on every keystroke, and a server that
        silently stayed in DNS mode would disagree with the radio button.
        """
        if mac is not None:
            self.mac_raw = mac.strip()
            self.mac, self.mac_error = "", ""
            if self.mac_raw:
                try:
                    self.mac = dhcp.mac_text(dhcp.mac_bytes(self.mac_raw))
                except ValueError as exc:
                    self.mac_error = str(exc)
            if self.selected and self.selected != self.mac:
                self.selected = ""          # typed over the selected box
        if any_mac is not None:
            self.any_mac = bool(any_mac)
        if mode in ("dns", "dhcp"):
            self.op_mode = mode
        if self.state != "idle":
            self.note = ("operation changed to %s mode - it takes effect on the next "
                         "start" % (self.op_mode.upper()))
        self.events.log("operation", mode=self.op_mode, mac=self.mac,
                        any_mac=self.any_mac, error=self.mac_error)
        return {"ok": not self.mac_error, "mode": self.op_mode, "mac": self.mac,
                "any": self.any_mac, "selected": self.selected,
                "error": self.mac_error}

    def dhcp_target(self):
        """The box an install would be for: the selected one, else the typed MAC."""
        return self.selected or self.mac or ""

    def start_plan(self, mode):
        """(dhcp_mac, dhcp_any, error) for a start, or error text when refused."""
        if mode == "dhcp_test":
            # "Discover Fetch Box": with the checkbox on, no MAC is needed.
            if self.any_mac:
                return (self.mac or None), True, ""
            if not self.mac:
                return None, False, (self.mac_error or
                                     "enter the MAC address printed on the bottom of "
                                     "the Fetch box, or tick 'Any Fetch MAC Address'")
            return self.mac, False, ""
        if mode in ("install", "uninstall") and self.op_mode == "dhcp":
            target = self.dhcp_target()
            if not target:
                return None, False, ("select a discovered box, or enter its MAC "
                                     "address, before arming")
            return target, False, ""
        return None, False, ""

    def operation_ready(self):
        if self.op_mode == "dhcp":
            return self.mac, "" if self.mac else (self.mac_error or
                                                  "enter the MAC address printed on "
                                                  "the bottom of the Fetch box")
        return None, ""

    async def start(self, mode):
        if mode not in ("listen", "dhcp_test", "install", "uninstall"):
            return {"ok": False, "state": self.state, "error": "unknown mode %r" % mode}
        if mode in ("install", "uninstall") and self.bundle is None:
            self.note = "choose an hdfr bundle first - the installer carries none of its own"
            return {"ok": False, "state": self.state, "error": self.note}
        dhcp_mac, dhcp_any, why = self.start_plan(mode)
        if why:
            self.note = why
            return {"ok": False, "state": self.state, "error": why}
        if self.core is not None:
            await self.stop()
        a = argparse.Namespace(**vars(self.args))
        a.log = None
        a.dhcp_mac = None
        a.dhcp_any = False
        a.dhcp_known_boxes = [dict(b) for b in self.boxes.values()]
        if mode == "listen":
            a.plan, a.bundle, a.spoof = None, None, []
            a.http_port = a.http_port or 80
            self.state = "listening"
        elif mode == "dhcp_test":
            # Deliberately no injection: the only claim being tested is that the
            # box takes a lease from us. Nothing is spoofed, so the box's own
            # lookups still resolve through the upstream and its UI keeps working.
            a.plan, a.bundle, a.spoof = None, None, []
            a.dhcp_mac, a.dhcp_any = dhcp_mac, dhcp_any
            a.http_port = 0
            self.state = "dhcp-test"
        else:
            a.bundle = self.bundle
            a.plan = mode                      # install | uninstall
            a.spoof = ["mw.fetchtv.com.au"] if mode == "install" else []
            a.http_port = a.http_port or 80
            a.dhcp_mac, a.dhcp_any = dhcp_mac, dhcp_any
            self.state = "armed"
        if a.dhcp_mac or a.dhcp_any:
            # Windows drops the inbound DISCOVER without a rule, which looks
            # exactly like a wrong MAC.
            for label, rc, msg in win.allow_dhcp():
                self.events.log("firewall", rule=label, rc=rc, note=msg)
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
        first_error = None
        for attempt in range(5):
            core = Core(a, self.events, on_hit=self._on_hit)
            try:
                await core.start()
                self.core = core
                break
            except PermissionError as exc:
                # Waiting never fixes this, and retrying would report a bogus
                # "port in use" once the earlier DNS socket is left behind.
                await core.stop()
                self.core = None
                self.state = "idle"
                self.note = "port needs administrator rights: %s" % exc
                return {"ok": False, "state": self.state, "error": self.note}
            except OSError as exc:
                # Whatever bound before the failure has to go, or the retry
                # collides with this run's own socket and hides the real error.
                first_error = first_error or exc
                await core.stop()
                if attempt == 4:
                    self.core = None
                    self.state = "idle"
                    self.note = "port still in use: %s" % first_error
                    return {"ok": False, "state": self.state, "error": self.note}
                await asyncio.sleep(0.3)
        if (a.dhcp_mac or a.dhcp_any) and self.core.race is None:
            self.note = ("the DHCP port is not available (something else owns UDP %d); "
                         "nothing is being offered" % a.dhcp_port)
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
        race = core.get("dhcp")
        self._sync_boxes(race)
        # The race, not the box's beacons, owns the state until something is served.
        state, note = race_view(self.state, self.note, race)
        target = self.dhcp_target() if self.op_mode == "dhcp" else ""
        boxes = []
        for b in sorted(self.boxes.values(), key=lambda x: -(x.get("last_seen") or 0)):
            boxes.append({"mac": b["mac"], "model": b.get("model") or "M6xxT",
                          "label": b.get("label") or b["mac"],
                          "client_id": b.get("client_id") or "",
                          "ip": b.get("ip"), "seen": bool(b.get("seen")),
                          "selected": b["mac"] == target})
        return {
            "banner": BANNER,
            "state": state,
            "note": note,
            "operation": {"mode": self.op_mode, "mac": self.mac, "raw": self.mac_raw,
                          "error": self.mac_error, "any": self.any_mac,
                          "selected": self.selected, "target": target,
                          "ready": bool(target) if self.op_mode == "dhcp" else True},
            "boxes": boxes,
            "dhcp": race,
            "host": self.args.answer_ip,
            "upstream": self.args.upstream,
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
            "events": [_event(r) for r in recs],
        }

    def diagnostic_text(self):
        """Everything needed to work out what happened, as one copyable blob."""
        out = [BANNER, "host for the box: %s" % self.args.answer_ip,
               "state: %s" % self.state,
               "operation: %s %s%s" % (self.op_mode, self.mac or "-",
                                      " any-fetch" if self.any_mac else ""),
               "boxes: %s" % (", ".join(b.get("label") or b["mac"]
                                        for b in self.boxes.values()) or "-"),
               "note: %s" % (self.note or "-"),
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


def _flag(value):
    """"1"/"true"/"on" -> True, "0"/"false"/"off" -> False, missing -> None."""
    if value is None or value == "":
        return None
    return str(value).strip().lower() in ("1", "true", "on", "yes")


async def reply(wizard, path, mode, after=0, mac=None, any_mac=None):
    """Return (body, content_type, code) for one request."""
    if path == "/status":
        return json.dumps(wizard.status(after)).encode(), "application/json", 200
    if path == "/diag":
        return wizard.diagnostic_text().encode(), "text/plain; charset=utf-8", 200
    if path == "/operation":
        return (json.dumps(wizard.set_operation(mode, mac, _flag(any_mac))).encode(),
                "application/json", 200)
    if path == "/select":
        return (json.dumps(wizard.select_box(mac)).encode(), "application/json", 200)
    if path == "/forget":
        return (json.dumps(wizard.forget_boxes()).encode(), "application/json", 200)
    if path == "/start" and mode in ("listen", "dhcp_test", "install", "uninstall"):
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
    # Blank values matter: "mac=" is how the UI clears the field.
    q = urllib.parse.parse_qs(query, keep_blank_values=True)
    mode = (q.get("mode") or [""])[0]
    mac = (q.get("mac") or [None])[0]
    any_mac = (q.get("any") or [None])[0]
    try:
        after = int((q.get("after") or ["0"])[0])
    except ValueError:
        after = 0
    try:
        body, ctype, code = await reply(wizard, path, mode, after, mac, any_mac)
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
