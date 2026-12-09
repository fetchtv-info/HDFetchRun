"""Windows-only concerns: elevation, firewall, message boxes.

Kept in one module and imported only when needed, so the Linux bench still runs
the rest of the package unchanged.
"""
import os
import subprocess
import sys

IS_WIN = sys.platform.startswith("win")

# A windowed (no-console) exe still spawns a console for each child process
# unless it is told not to. Without this netsh flashes a cmd.exe per port.
NO_WINDOW = 0x08000000 if IS_WIN else 0


def _quiet_kwargs():
    if not IS_WIN:
        return {}
    si = getattr(subprocess, "STARTUPINFO")()          # Windows-only attribute
    si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW")
    si.wShowWindow = 0        # SW_HIDE
    return {"startupinfo": si, "creationflags": NO_WINDOW}

# Ports the installer must own for the box to reach it at all.
REQUIRED = [("UDP", 53, "DNS"), ("TCP", 443, "HTTPS"), ("TCP", 80, "HTTP"),
            ("UDP", 6969, "TFTP")]


def is_admin():
    if not IS_WIN:
        return True
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:      # noqa: BLE001
        return False


def elevate(argv=None):
    """Relaunch this executable elevated. Returns True if a new process started.

    Ports 53/443/80 are privileged on Windows, and so are the firewall changes,
    so the whole process runs elevated rather than half of it.
    """
    import ctypes
    argv = argv if argv is not None else sys.argv
    if getattr(sys, "frozen", False):
        exe, params = sys.executable, " ".join('"%s"' % a for a in argv[1:])
    else:
        exe = sys.executable
        params = " ".join('"%s"' % a for a in ["-m", "hdfi.launcher"] + argv[1:])
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return rc > 32


def firewall_rules(remove=False):
    """Allow inbound 53/udp, 80/tcp, 443/tcp for the duration of the session.

    Windows silently drops inbound on these otherwise, and a user seeing
    "nothing happens" has no way to diagnose it.
    """
    if not IS_WIN:
        return []
    out = []
    for proto, port, label in REQUIRED:
        args = ["netsh", "advfirewall", "firewall",
                "delete" if remove else "add", "rule",
                "name=HDFetchRun installer %s %d" % (label, port)]
        if not remove:
            args += ["dir=in", "action=allow", "protocol=%s" % proto,
                     "localport=%d" % port]
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=20,
                               **_quiet_kwargs())
            out.append((label, r.returncode, (r.stdout or r.stderr).strip()[:200]))
        except Exception as exc:      # noqa: BLE001
            out.append((label, -1, str(exc)))
    return out


def ports_for(args):
    """The ports this run actually wants, in REQUIRED's shape."""
    out = [("UDP", args.dns_port, "DNS")]
    if getattr(args, "tls_port", 0):
        out.append(("TCP", args.tls_port, "HTTPS"))
    if getattr(args, "http_port", 0):
        out.append(("TCP", args.http_port, "HTTP"))
    return out


def port_report(ports=None):
    """Which of the ports we need failed to bind, and why."""
    import socket
    problems = []
    for proto, port, label in (ports or REQUIRED):
        kind = socket.SOCK_DGRAM if proto == "UDP" else socket.SOCK_STREAM
        s = socket.socket(socket.AF_INET, kind)
        try:
            if kind == socket.SOCK_STREAM:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port))
        except PermissionError:
            problems.append("%s %d (%s) needs administrator rights" % (proto, port, label))
        except OSError as exc:
            problems.append("%s %d (%s) unavailable: %s" % (proto, port, label, exc))
        finally:
            s.close()
    return problems


def dns_servers():
    """The DNS servers Windows has configured, in adapter order.

    GetNetworkParams rather than parsing `ipconfig /all`: the output is
    localised ("DNS-Server" on a German Windows) and running ipconfig with a
    hidden console is still a process spawn for something ctypes answers.
    """
    if not IS_WIN:
        return []
    import ctypes
    from ctypes import wintypes

    class IP_ADDR_STRING(ctypes.Structure):
        pass

    IP_ADDR_STRING._fields_ = [
        ("Next", ctypes.POINTER(IP_ADDR_STRING)),
        ("IpAddress", ctypes.c_char * 16),
        ("IpMask", ctypes.c_char * 16),
        ("Context", ctypes.c_ulong),
    ]

    class FIXED_INFO(ctypes.Structure):
        _fields_ = [
            ("HostName", ctypes.c_char * 132),
            ("DomainName", ctypes.c_char * 132),
            ("CurrentDnsServer", ctypes.POINTER(IP_ADDR_STRING)),
            ("DnsServerList", IP_ADDR_STRING),
        ]

    ERROR_BUFFER_OVERFLOW = 111
    iphlpapi = ctypes.windll.iphlpapi
    size = wintypes.ULONG(0)
    if iphlpapi.GetNetworkParams(None, ctypes.byref(size)) != ERROR_BUFFER_OVERFLOW:
        return []
    buf = ctypes.create_string_buffer(size.value)
    if iphlpapi.GetNetworkParams(buf, ctypes.byref(size)) != 0:
        return []
    info = ctypes.cast(buf, ctypes.POINTER(FIXED_INFO)).contents
    out, node = [], info.DnsServerList
    while True:
        ip = node.IpAddress.split(b"\x00")[0].decode("ascii", "ignore")
        if ip and ip != "0.0.0.0":
            out.append(ip)
        if not node.Next:
            break
        node = node.Next.contents
    return out


def message_box(text, title="HDFetchRun Installer"):
    if not IS_WIN:
        print(text)
        return
    import ctypes
    ctypes.windll.user32.MessageBoxW(None, text, title, 0x10)
