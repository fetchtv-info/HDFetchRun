"""Entry point for the shipped executable.

Does the Windows-specific setup (elevation, firewall, ports, log file), then
hands over to the wizard. Two ways to show the UI:

  window   pywebview in the main thread, servers in a worker thread. Closing
           the window stops everything - nothing is left running in the
           background, which is what a browser tab could never guarantee.
  browser  fallback when pywebview is unavailable: opens the default browser.

Run from source as `python -m hdfi.launcher`.
"""
import argparse
import asyncio
import importlib.util
import os
import sys
import threading
import traceback
import webbrowser

from . import bundle as bundlelib, resources, win
from .cli import build_parser, system_upstream
from .core import lan_ip
from .version import BANNER

TITLE = "HDFetchRun Installer"


def _log_path():
    return os.path.join(resources.user_dir(), "installer.log")


def _redirect_output():
    """A windowed exe has no stdout; keep the output somewhere useful."""
    path = _log_path()
    fh = open(path, "a", encoding="utf-8", buffering=1)
    sys.stdout = fh
    sys.stderr = fh
    return path


def build_args(argv=None):
    ap = build_parser()
    ap.prog = "HDFetchRun"
    ap.add_argument("--ui-port", type=int, default=8123)
    ap.add_argument("--no-browser", action="store_true", help="do not open any UI")
    ap.add_argument("--no-window", action="store_true", help="use a browser tab, not a window")
    ap.add_argument("--no-elevate", action="store_true")
    ap.add_argument("--no-firewall", action="store_true")
    args = ap.parse_args(argv)

    if not args.payload_dir:
        args.payload_dir = resources.asset("payloads")
    if not args.bundle:
        args.bundle = (resources.bundled_bundle() or bundlelib.default_path())
    if not args.cert_dir or args.cert_dir == os.path.expanduser("~/.hdfi/certs"):
        args.cert_dir = os.path.join(resources.user_dir(), "certs")
    if args.answer_ip in (None, "", "192.168.1.10"):
        args.answer_ip = lan_ip()
    # The CLI did this in main(); the launcher is a separate entry point, so
    # without this the exe ran with no upstream and silently dropped every
    # query it did not spoof.
    if not args.upstream and not args.no_forward:
        args.upstream = system_upstream()
    if args.upstream:
        print("upstream DNS: %s" % args.upstream, flush=True)
    else:
        print("upstream DNS: none (only spoofed names will resolve; the rest get "
              "SERVFAIL - pass --upstream)", flush=True)
    args.log = None                      # the wizard keeps its own ring
    return args


def asyncio_selfcheck():
    """Prove the event loop can do what the servers need, before a box is waiting.

    Windows uses the Proactor loop; Linux uses the selector loop. Both are
    supposed to support datagram endpoints, but "supposed to" is what the VM run
    is for, so fail here with a readable message rather than 30 seconds later.
    """
    async def probe():
        loop = asyncio.get_running_loop()

        class Noop(asyncio.DatagramProtocol):
            pass

        transport, _ = await loop.create_datagram_endpoint(
            Noop, local_addr=("127.0.0.1", 0))
        transport.close()
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        server.close()

    try:
        asyncio.run(probe())
        return None
    except Exception as exc:      # noqa: BLE001
        return "%s: %s" % (type(exc).__name__, exc)


# --- servers ---------------------------------------------------------------

def _start_servers(args, loop, ready, box):
    """Worker thread: own the asyncio loop for the life of the process."""
    from .wizard import Wizard, handle

    asyncio.set_event_loop(loop)
    wizard = Wizard(args)
    box["wizard"] = wizard
    server = loop.run_until_complete(asyncio.start_server(
        lambda r, w: handle(r, w, wizard), "127.0.0.1", args.ui_port))
    box["server"] = server
    print("%s\nwizard on http://127.0.0.1:%d/\nhost for the box: %s\nbundle: %s"
          % (BANNER, args.ui_port, args.answer_ip, args.bundle), flush=True)
    ready.set()
    try:
        loop.run_forever()
    finally:
        loop.run_until_complete(wizard.stop())
        server.close()
        loop.close()
        print("stopped", flush=True)


def run_window(args):
    """pywebview window. Returns when the window closes."""
    import webview  # type: ignore[import-not-found]  # optional dependency

    loop = asyncio.new_event_loop()
    ready, box = threading.Event(), {}
    thread = threading.Thread(target=_start_servers, args=(args, loop, ready, box),
                              daemon=True)
    thread.start()
    if not ready.wait(15):
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        raise RuntimeError("the servers did not start within 15 seconds")

    url = "http://127.0.0.1:%d/" % args.ui_port
    try:
        window = webview.create_window(TITLE, url, width=1120, height=940,
                                       min_size=(820, 620))
        # The UI's Quit button closes the window; webview.start() then returns.
        box["wizard"].on_quit = lambda: window.destroy()
        webview.start()
    finally:
        # Also reached when the backend is missing: stop the servers before
        # show_ui falls back to a browser, or the fallback cannot bind the port.
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)


async def run_browser(args):
    from .wizard import Wizard, handle

    wizard = Wizard(args)
    server = await asyncio.start_server(
        lambda r, w: handle(r, w, wizard), "127.0.0.1", args.ui_port)
    url = "http://127.0.0.1:%d/" % args.ui_port
    print("%s\nwizard on %s\nhost for the box: %s\nbundle: %s"
          % (BANNER, url, args.answer_ip, args.bundle), flush=True)
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    # Stopping the loop under a pending await raises "Event loop stopped before
    # Future completed", which an outer handler would report as a crash on a
    # perfectly normal quit. Release the await instead.
    def _quit() -> None:
        loop.call_soon_threadsafe(stop.set)

    wizard.on_quit = _quit
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:      # noqa: BLE001
            pass
    try:
        await stop.wait()
    finally:
        await wizard.stop()
        server.close()


def has_webview():
    return importlib.util.find_spec("webview") is not None


def show_ui(args):
    """Window if we can, browser if we must, nothing if asked."""
    if args.no_browser:
        args.no_window = True
        asyncio.run(run_browser(args))
        return
    if not args.no_window and has_webview():
        try:
            run_window(args)
            return
        except Exception as exc:      # noqa: BLE001
            print("webview unavailable (%s); falling back to a browser tab" % exc, flush=True)
    asyncio.run(run_browser(args))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if win.IS_WIN:
        _redirect_output()
        if not win.is_admin() and "--no-elevate" not in argv:
            if win.elevate([sys.argv[0]] + argv if not getattr(sys, "frozen", False) else None):
                return 0
            win.message_box("Could not obtain administrator rights.\n\n"
                            "The installer needs them for ports 53, 80 and 443.")
            return 1

    try:
        args = build_args(argv)
        if win.IS_WIN and not args.no_firewall:
            for label, rc, msg in win.firewall_rules():
                print("firewall %s: rc=%d %s" % (label, rc, msg), flush=True)
        broken = asyncio_selfcheck()
        if broken:
            text = ("This Python build cannot open the network sockets the "
                    "installer needs:\n\n" + broken)
            print(text, flush=True)
            if win.IS_WIN:
                win.message_box(text)
            return 1
        problems = win.port_report(win.ports_for(args))
        if problems:
            text = ("These ports are not available:\n\n" + "\n".join(problems) +
                    "\n\nIf it says 'needs administrator rights', run the installer "
                    "as an administrator. Otherwise something else holds the port - "
                    "another DNS server, a web server, or Hyper-V/WSL reserving it.")
            print(text, flush=True)
            if win.IS_WIN:
                win.message_box(text)
            return 1
        show_ui(args)
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception:                       # noqa: BLE001
        detail = traceback.format_exc()
        print(detail, flush=True)
        if win.IS_WIN:
            win.message_box("The installer stopped unexpectedly:\n\n" +
                            detail.strip().splitlines()[-1] +
                            "\n\nFull log: " + _log_path())
        return 1


if __name__ == "__main__":
    sys.exit(main())
