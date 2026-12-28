"""Command line for hdfi. Everything that decides what to serve lives in core."""
import argparse
import asyncio
import os
import sys

from . import resources, win
from .core import Core, UpstreamRelay, lan_ip  # noqa: F401  (UpstreamRelay re-export)
from .events import EventLog
from .version import BANNER, REVISION, VERSION


def system_upstream():
    """First configured DNS server, per platform.

    Windows has no resolv.conf, and returning None there means every query is
    forwarded nowhere: clients retry and the installer looks broken while
    logging perfectly healthy queries.
    """
    if win.IS_WIN:
        for ip in win.dns_servers():
            return ip
        return None
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                if line.startswith("nameserver"):
                    return line.split()[1]
    except OSError:
        pass
    return None


def make_on_hit(args):
    def on_hit(route, target):
        if route.name == "appcache":
            print("BRANCH appcache: served the cache reset for %s" % target, flush=True)
            print("  -> reboot the box; it will ask for sui_redirect next boot", flush=True)
        elif route.name == "redirect":
            print("BRANCH redirect: served the injector for %s" % target, flush=True)
        elif route.name == "bundle":
            print("BUILD the box fetched the bundle", flush=True)
    return on_hit


async def serve(args):
    print(BANNER, flush=True)
    if args.plan and not args.http_port:
        print("WARNING: --plan needs plain HTTP - the box's wget has no TLS and "
              "fetches the bundle over http://<host>/__bundle", flush=True)
        print("         add: --http-port 80", flush=True)
    if args.plan == "install" and not args.spoof:
        args.spoof = ["mw.fetchtv.com.au"]
        print("note: --plan install implies --spoof mw.fetchtv.com.au", flush=True)
    if args.plan == "uninstall":
        print("uninstall runs over the LAN, not DNS: the box is running HDFR and its "
              "DNS is already back to normal.", flush=True)
        print("  1. serve http://%s:%d/uninstall.htm" % (args.answer_ip, args.http_port or 80),
              flush=True)
        print("  2. push the box's own page there, e.g.", flush=True)
        print("     curl -G --data-urlencode 'cmd=js' \\", flush=True)
        print("       --data-urlencode \"arg=location.href='http://%s:%d/uninstall.htm'\" \\"
              % (args.answer_ip, args.http_port or 80), flush=True)
        print("       http://<box>:8080/api/cmd", flush=True)

    if not args.payload_dir:
        args.payload_dir = resources.asset("payloads")
    events = EventLog(args.log)
    core = Core(args, events, on_hit=make_on_hit(args))
    await core.start()
    for s in core.servers:
        for sock in s.sockets:
            print("listening %s" % (sock.getsockname(),), flush=True)

    if args.seconds:
        await asyncio.sleep(args.seconds)
    else:
        await asyncio.Event().wait()
    await core.stop()
    events.close()


def build_parser():
    p = argparse.ArgumentParser(
        prog="hdfi",
        description="DNS + TLS/SNI serving for the HDFetchRun installer. "
                    "Without --spoof nothing is answered locally: every query is "
                    "logged and forwarded.")
    p.add_argument("--version", action="version", version=BANNER)
    p.add_argument("--bind", default="0.0.0.0", help="address to listen on")
    p.add_argument("--answer-ip", default="192.168.1.10",
                   help="address to return for spoofed names")
    p.add_argument("--spoof", action="append", default=[],
                   metavar="GLOB", help="name glob to answer locally (repeatable)")
    p.add_argument("--upstream", default=None,
                   help="DNS server to forward everything else to")
    p.add_argument("--no-forward", action="store_true",
                   help="answer only spoofed names and stay silent otherwise")
    p.add_argument("--route", action="append", default=[], metavar="GLOB=PATH[::MIME]",
                   help="serve PATH for requests matching GLOB (repeatable)")
    p.add_argument("--plan", default=None, choices=["install", "uninstall"],
                   help="install: wire both entry states (appcache reset, then "
                        "sui_redirect). uninstall: serve the payload at "
                        "/uninstall.htm to push into the running HDFR page")
    p.add_argument("--payload-dir", default=None,
                   help="defaults to the bundled payloads directory")
    p.add_argument("--bundle", default=None,
                   help="tarball served at /__bundle, md5 published at /__config")
    p.add_argument("--dns-port", type=int, default=53)
    p.add_argument("--tls-port", type=int, default=443)
    p.add_argument("--http-port", type=int, default=0, help="0 disables plain HTTP")
    p.add_argument("--cert-dir", default=os.path.expanduser("~/.hdfi/certs"))
    p.add_argument("--log", default="events.jsonl")
    p.add_argument("--seconds", type=float, default=0,
                   help="exit after N seconds (default: run until Ctrl-C)")
    # --- DHCP mode --------------------------------------------------------
    p.add_argument("--dhcp-mac", default=None, metavar="MAC",
                   help="answer DHCP for this box MAC: offer it a lease with the "
                        "LAN gateway and this host as DNS, before the router does")
    p.add_argument("--dhcp-any", action="store_true",
                   help="answer any FetchTV box (chaddr 0c:56:5c and option 61 in "
                        "the M6xxT-<mac> shape) when no MAC is given, and list what "
                        "turns up")
    p.add_argument("--dhcp-gateway", default=None,
                   help="gateway to hand out (default: this host's default route)")
    p.add_argument("--dhcp-mask", default=None,
                   help="netmask to hand out (default: this host's on-link mask)")
    p.add_argument("--dhcp-offer-ip", default=None,
                   help="address to offer (default: a free-looking one on our subnet)")
    p.add_argument("--dhcp-box-ip", default=None,
                   help="where the box is now, for a more useful spoofed DHCPRELEASE")
    p.add_argument("--dhcp-lease", type=int, default=3600,
                   help="lease time in seconds (long, so nothing renews mid-install)")
    p.add_argument("--dhcp-seconds", type=float, default=90.0,
                   help="how long to keep offering before giving up")
    p.add_argument("--dhcp-port", type=int, default=67)
    p.add_argument("--dhcp-client-port", type=int, default=68)
    p.add_argument("--no-dhcp-preack", action="store_true",
                   help="do not send a speculative DHCPACK alongside each OFFER")
    p.add_argument("--no-dhcp-nak-retry", action="store_true",
                   help="when the box picks the router's offer, accept it; by "
                        "default we NAK that REQUEST so the box starts over")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.no_forward:
        args.upstream = None
    elif not args.upstream:
        args.upstream = system_upstream()
    try:
        asyncio.run(serve(args))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
