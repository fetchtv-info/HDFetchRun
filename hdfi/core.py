"""Start and stop the DNS/TLS/HTTP trio.

One code path for the CLI and the wizard: everything that decides *what* to serve
lives here, so a wizard run and a command-line run cannot diverge.
"""
import asyncio
import hashlib
import json
import os
import socket
import tempfile

from . import bundle as bundlelib
from . import dhcp, resources, win
from .dns import Resolver
from .http import Route, Router, handle_client
from .tls import make_context
from .version import REVISION


class UpstreamRelay(asyncio.DatagramProtocol):
    """One socket to the real resolver; replies go back to the Resolver.

    The endpoint is connect()ed, so sendto() takes the query alone. The transport
    only exists after connection_made(), hence the guard.
    """

    def __init__(self, resolver):
        self.resolver = resolver
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def sendto(self, data):
        if self.transport is not None:
            self.transport.sendto(data)

    def datagram_received(self, data, addr):
        self.resolver.relayed(data, addr)


def lan_ip():
    """The address a box on the LAN would reach us on."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def add_plan(router, plan, payload_dir):
    """Wire the routes for a plan. See docs/two-branches.md and docs/install-flow.md."""
    if plan not in ("install", "uninstall"):
        raise SystemExit("unknown plan %r (install or uninstall)" % plan)
    if plan == "install":
        router.routes.append(Route("*gen2.appcache*", payload_dir + "/gen2.appcache",
                                   "text/cache-manifest", name="appcache"))
        router.routes.append(Route("*sui_redirect*", payload_dir + "/install.htm",
                                   "text/html", name="redirect"))
    else:
        router.routes.append(Route("*uninstall*", payload_dir + "/install.htm",
                                   "text/html", name="redirect"))


def add_bundle(router, bundle, answer_ip, plan, upstream=None):
    """Snapshot the bundle, publish its hash, serve the snapshot.

    `bundle` is a validated hdfi.bundle.Bundle: the operator supplied the file
    and its hashes are already checked, so nothing here reads the disk again.
    """
    raw = bundle.raw
    md5 = bundle.md5
    cfg = {"host": answer_ip, "bundle": "__bundle", "md5": md5,
           "size": len(raw), "revision": REVISION, "mode": plan or "install",
           "tftp_port": 6969}
    # Handed to install.sh so it restores dns1 to a resolver that actually
    # answers, rather than assuming the gateway is one.
    restore = ""
    if upstream:
        try:
            import ipaddress
            restore = str(ipaddress.IPv4Address(upstream))
        except ValueError:
            restore = ""
    cfg["restore_dns"] = restore
    # Known-good vendor hashes travel inside the bundle, so hdfr can change what
    # it considers current without any installer change.
    cfg.update(bundle.gate())
    cfg["hdfr_version"] = bundle.version
    tmp = tempfile.mkdtemp(prefix="hdfi-")
    cfg_path = os.path.join(tmp, "config.json")
    with open(cfg_path, "w") as fh:
        json.dump(cfg, fh)
    snap = os.path.join(tmp, "bundle.tgz")
    with open(snap, "wb") as fh:
        fh.write(raw)
    router.routes.append(Route("*__config*", cfg_path, "application/json", name="config"))
    router.routes.append(Route("*__bundle*", snap, "application/octet-stream", name="bundle"))
    return md5, len(raw)


def build_router(args):
    if not getattr(args, "payload_dir", None):
        # Every entry point lands here, so resolve once: the wizard's path had
        # its own default and passed None straight into add_plan.
        args.payload_dir = resources.asset("payloads")
    router = Router([])
    for spec in getattr(args, "route", None) or []:
        pattern, _, rest = spec.partition("=")
        if not rest:
            raise SystemExit("route must be GLOB=PATH[::MIME], got %r" % spec)
        path, _, mime = rest.partition("::")
        router.routes.append(Route(pattern, path, mime or None))
    if args.plan:
        add_plan(router, args.plan, args.payload_dir)
    md5 = size = None
    if args.bundle:
        if isinstance(args.bundle, str):
            # A path from --bundle or an upload: validate once, here, so every
            # later step can trust the object.
            try:
                args.bundle = bundlelib.load(args.bundle)
            except bundlelib.BundleError as exc:
                raise SystemExit("bundle: %s" % exc)
        md5, size = add_bundle(router, args.bundle, args.answer_ip, args.plan,
                               getattr(args, "upstream", None))
        args.bundle_version = args.bundle.version
    return router, md5, size


class Core:
    """A running installer server. start() / stop(), and status() for a UI."""

    def __init__(self, args, events, on_hit=None):
        self.args = args
        self.events = events
        self.on_hit = on_hit
        self.router = None
        self.dns_proto = None
        self.dns_transport = None
        self.servers = []
        self.bundle_md5 = None
        self.bundle_size = None
        self.race = None

    async def start(self):
        a = self.args
        loop = asyncio.get_running_loop()
        self.router, self.bundle_md5, self.bundle_size = build_router(a)

        self.dns_transport, self.dns_proto = await loop.create_datagram_endpoint(
            lambda: Resolver(self.events, a.answer_ip, overrides=a.spoof,
                             upstream=a.upstream, on_query=self._on_query),
            local_addr=(a.bind, a.dns_port))
        if a.upstream:
            _s, relay = await loop.create_datagram_endpoint(
                lambda: UpstreamRelay(self.dns_proto), remote_addr=(a.upstream, 53))
            self.dns_proto.attach_relay(relay)

        if a.tls_port:
            ctx = make_context(a.cert_dir, self.events)
            self.servers.append(await asyncio.start_server(
                self._make_handler("tls"), a.bind, a.tls_port, ssl=ctx))
        if a.http_port:
            self.servers.append(await asyncio.start_server(
                self._make_handler("http"), a.bind, a.http_port))

        if getattr(a, "dhcp_mac", None) or getattr(a, "dhcp_any", False):
            self.race = await self._start_race(a)
        self.events.log("start", dns="%s:%d" % (a.bind, a.dns_port),
                        upstream=a.upstream, tls=a.tls_port, http=a.http_port,
                        spoof=a.spoof, routes=len(self.router.routes),
                        plan=a.plan,
                        bundle=getattr(a.bundle, "name", lambda: a.bundle)()
                        if a.bundle else None,
                        bundle_md5=self.bundle_md5,
                        bundle_size=self.bundle_size)
        return self

    def _on_query(self, client_ip):
        """A DNS query landed: the DHCP race treats a foreign client as proof."""
        if self.race is not None:
            self.race.note_dns(client_ip)

    async def _start_race(self, a):
        """DHCP mode: answer the box's DISCOVER for the MAC the operator typed."""
        gateway, mask = a.dhcp_gateway, a.dhcp_mask
        source = "override"
        if not (gateway and mask):
            found_gw, found_mask, source = win.lan_info(a.answer_ip)
            gateway = gateway or found_gw
            mask = mask or found_mask
        if not gateway:
            self.events.log("dhcp_no_gateway", note="no default route found; "
                                                    "offers will carry no router option")
        any_fetch = bool(getattr(a, "dhcp_any", False))
        self.events.log("dhcp_start", mac=a.dhcp_mac or "any Fetch box",
                        any_fetch=any_fetch, server=a.answer_ip,
                        gateway=gateway, mask=mask, source=source,
                        offer=a.dhcp_offer_ip or "auto", seconds=a.dhcp_seconds)
        race = dhcp.DhcpRace(self.events, a.dhcp_mac, a.answer_ip, gateway=gateway,
                            offer_ip=a.dhcp_offer_ip, mask=mask, lease=a.dhcp_lease,
                            seconds=a.dhcp_seconds, preack=not a.no_dhcp_preack,
                            nak_retry=not a.no_dhcp_nak_retry,
                            any_fetch=any_fetch,
                            known_boxes=getattr(a, "dhcp_known_boxes", None),
                            port=a.dhcp_port, client_port=a.dhcp_client_port,
                            box_ip=a.dhcp_box_ip)
        try:
            await race.start()
        except OSError as exc:
            self.events.log("dhcp_failed", error=str(exc))
            print("dhcp unavailable (%s): the box cannot be offered a lease" % exc,
                  flush=True)
            return None
        return race

    def _make_handler(self, tag):
        async def handler(reader, writer):
            await handle_client(reader, writer, self.router, self.events, tag, self.on_hit)
        return handler

    async def stop(self):
        for s in self.servers:
            s.close()
            try:
                await s.wait_closed()
            except Exception:      # noqa: BLE001
                pass
        self.servers = []
        if self.race is not None:
            await self.race.stop()
            self.race = None
        if self.dns_transport is not None:
            self.dns_transport.close()
            self.dns_transport = None
            # close() only schedules; without a tick the UDP socket is still
            # bound when a restart rebinds the same port.
            await asyncio.sleep(0.05)
        self.events.log("stop")

    def status(self):
        return {
            "upstream": self.args.upstream,
            "hdfr_version": getattr(self.args, "bundle_version", None),
            "fp": sorted(getattr(getattr(self.args, "bundle", None), "fingerprints", {}) or {}),
            "answer_ip": self.args.answer_ip,
            "bundle_md5": self.bundle_md5,
            "bundle_size": self.bundle_size,
            "routes": [r.name for r in (self.router.routes if self.router else [])],
            "spots": [s.sockets[0].getsockname() for s in self.servers if s.sockets],
            "served": self.dns_proto.served if self.dns_proto else 0,
            "forwarded": self.dns_proto.forwarded if self.dns_proto else 0,
            "dhcp": self.race.status() if self.race else None,
        }
