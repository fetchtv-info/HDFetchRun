"""Windows-only concerns: elevation, firewall, message boxes.

Kept in one module and imported only when needed, so the Linux bench still runs
the rest of the package unchanged.
"""
import ipaddress
import json
import os
import socket
import struct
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
    if getattr(args, "dhcp_mac", None) or getattr(args, "dhcp_any", False):
        out.append(("UDP", args.dhcp_port, "DHCP"))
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


# --- routing ---------------------------------------------------------------

def _numeric_routes():
    """[(dest, mask, gateway, iface)] from the OS routing table.

    Windows' `route print` headers are localised but the rows are numbers, so
    this parses the rows instead of the headings. Linux reads /proc/net/route,
    where every field is little-endian hex.
    """
    out = []
    if IS_WIN:
        try:
            r = subprocess.run(["route", "print", "-4"], capture_output=True,
                               text=True, timeout=15, **_quiet_kwargs())
        except Exception:      # noqa: BLE001
            return out
        for line in (r.stdout or "").splitlines():
            f = line.split()
            if len(f) < 4:
                continue
            try:
                dest = ipaddress.IPv4Address(f[0])
                mask = ipaddress.IPv4Address(f[1])
                # "On-link" is not an address; treat it as "no next hop".
                gw = (ipaddress.IPv4Address("0.0.0.0")
                      if f[2].lower().startswith("on") else ipaddress.IPv4Address(f[2]))
            except ValueError:
                continue
            out.append((dest, mask, gw, f[3]))
        return out
    try:
        with open("/proc/net/route") as fh:
            rows = fh.read().splitlines()[1:]
    except OSError:
        return out
    for line in rows:
        f = line.split()
        if len(f) < 8:
            continue
        try:
            dest = socket.inet_ntoa(struct.pack("<L", int(f[1], 16)))
            gw = socket.inet_ntoa(struct.pack("<L", int(f[2], 16)))
            mask = socket.inet_ntoa(struct.pack("<L", int(f[7], 16)))
        except (ValueError, struct.error):
            continue
        out.append((ipaddress.IPv4Address(dest), ipaddress.IPv4Address(mask),
                    ipaddress.IPv4Address(gw), f[0]))
    return out


_LAN_CACHE = {}


def _ps_json(script, timeout=20):
    """Run a PowerShell snippet and parse its JSON. None on any failure."""
    if not IS_WIN:
        return None
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive",
                            "-Command", script],
                           capture_output=True, text=True, timeout=timeout,
                           **_quiet_kwargs())
    except Exception:                        # noqa: BLE001
        return None
    text = (r.stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _ps_lan(ip):
    """Ask Windows for this adapter's own prefix and default route.

    The route table is not good enough on its own: it carries on-link routes
    for virtual adapters, and its gateway column is the localised word
    "On-link", so a parse can end up picking a wider prefix than the adapter
    actually has. Get-NetIPAddress reports the prefix that ipconfig shows, and
    its output is structured, so no locale is involved.
    """
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$a = Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred | "
        "Where-Object { $_.IPAddress -eq '%s' } | Select-Object -First 1 "
        "IPAddress,PrefixLength,InterfaceIndex;"
        "$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
        "Sort-Object RouteMetric,InterfaceMetric | "
        "Select-Object NextHop,InterfaceIndex;"
        "@{ addr = $a; routes = @($r) } | ConvertTo-Json -Depth 4 -Compress"
    ) % ip
    j = _ps_json(script)
    if not isinstance(j, dict) or not j.get("addr"):
        return None
    addr = j["addr"]
    try:
        prefix = int(addr.get("PrefixLength"))
    except (TypeError, ValueError):
        return None
    if prefix < 8 or prefix > 30:      # not a LAN prefix (host route, loopback)
        return None
    gateway, iface = None, addr.get("InterfaceIndex")
    for route in (j.get("routes") or []):
        if not isinstance(route, dict):
            continue
        hop = (route.get("NextHop") or "").strip()
        if not hop or hop == "0.0.0.0":
            continue
        if route.get("InterfaceIndex") == iface:
            gateway = hop
            break
        gateway = gateway or hop
    return {"ip": addr.get("IPAddress"), "prefix": prefix,
            "mask": str(ipaddress.IPv4Network("0.0.0.0/%d" % prefix).netmask),
            "gateway": gateway, "source": "powershell"}


def lan_info(ip):
    """(gateway, mask, source) for the adapter that owns `ip`.

    Cached for the life of the process: the answer is needed once per arm and
    PowerShell costs a few hundred milliseconds.
    """
    if ip in _LAN_CACHE:
        return _LAN_CACHE[ip]
    out = (None, "255.255.255.0", "fallback")
    ps = _ps_lan(ip)
    if ps and ps.get("mask"):
        out = (ps.get("gateway"), ps["mask"], ps["source"])
        if not out[0]:
            gw = default_gateway()
            if gw:
                out = (gw, ps["mask"], "powershell+route")
    else:
        gw = default_gateway()
        mask = lan_netmask(ip)
        if gw or mask != "255.255.255.0":
            out = (gw, mask, "route")
    _LAN_CACHE[ip] = out
    return out


def default_gateway():
    """The LAN gateway the box should be told to use."""
    for dest, _mask, gw, _if in _numeric_routes():
        if dest == ipaddress.IPv4Address("0.0.0.0") and \
                gw != ipaddress.IPv4Address("0.0.0.0"):
            return str(gw)
    return None


def lan_netmask(ip):
    """The longest matching on-link mask for our own address.

    Guessing /24 is wrong on a /16 LAN: the box would then consider a gateway
    outside its subnet and never reach it. The /0 default route "contains"
    every address, so anything matching only the default is discarded.
    """
    best = None
    try:
        mine = ipaddress.IPv4Address(ip)
    except ValueError:
        return "255.255.255.0"
    for dest, mask, _gw, _if in _numeric_routes():
        try:
            net = ipaddress.IPv4Network("%s/%s" % (dest, mask), strict=False)
        except ValueError:
            continue
        # Windows adds a host route for the adapter's own address
        # ("10.1.1.146 255.255.255.255 On-link 10.1.1.146"): on-link and the
        # longest prefix, so a naive longest-prefix pick returns /32 and the
        # pool picker then computes an address off the subnet.
        if net.prefixlen < 8 or net.prefixlen > 30:
            continue                      # default route, nonsense, or a host route
        if mine in net and (best is None or net.prefixlen > best.prefixlen):
            best = net
    return str(best.netmask) if best else "255.255.255.0"


def allow_dhcp(remove=False):
    """Open inbound UDP/67 for the DHCP race.

    Not part of REQUIRED: DNS mode never binds 67, and a rule for a port this
    run does not use is one more thing to explain. Windows drops the inbound
    DISCOVER silently, which looks exactly like "the MAC is wrong".
    """
    if not IS_WIN:
        return []
    args = ["netsh", "advfirewall", "firewall",
            "delete" if remove else "add", "rule",
            "name=HDFetchRun installer DHCP 67"]
    if not remove:
        args += ["dir=in", "action=allow", "protocol=UDP", "localport=67"]
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=20,
                           **_quiet_kwargs())
        return [("DHCP", r.returncode, (r.stdout or r.stderr).strip()[:200])]
    except Exception as exc:      # noqa: BLE001
        return [("DHCP", -1, str(exc))]


def message_box(text, title="HDFetchRun Installer"):
    if not IS_WIN:
        print(text)
        return
    import ctypes
    ctypes.windll.user32.MessageBoxW(None, text, title, 0x10)
