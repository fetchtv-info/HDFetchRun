"""Answer DHCP for one MAC, so the box comes to us for DNS instead of the router.

The DNS path needs the operator to type this PC into the box's DNS setting.
This path tries to avoid that: spoof a DHCPRELEASE from the box so the router
forgets its lease, then answer its DISCOVER before the router does, handing out
the real default gateway and this PC as DNS.

Three things are worth being explicit about, because they decide whether this
works at all:

* The box's DISCOVER is broadcast, so we see it. The router's OFFER is usually
  unicast to the box, so we do *not* see it - the only evidence we lost is the
  box's REQUEST carrying somebody else's server id.
* Windows cannot put a frame on the wire with a forged source MAC without a
  packet driver. So the box's ARP entry for the gateway stays the router's real
  MAC; handing out the real gateway keeps that working, and handing out our own
  address as gateway would black-hole the box.
* A box with a lease it still believes is valid does not DISCOVER at all. It
  sends a REQUEST for its old address (INIT-REBOOT). That is why the spoofed
  RELEASE matters: with the router's lease record gone, that REQUEST gets NAKed
  and the box falls through to DISCOVER, where we can win. We also ACK such a
  REQUEST ourselves when it arrives first, which wins without any DISCOVER.

Only packets whose chaddr is the configured MAC are ever answered. That is the
difference between impersonating one client and being a second DHCP server on
somebody's LAN.
"""
import asyncio
import ipaddress
import os
import re
import select
import socket
import struct
import subprocess
import threading
import time

MAGIC = b"\x63\x82\x53\x63"
BOOTREQUEST, BOOTREPLY = 1, 2
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = 1, 2, 3, 4, 5, 6, 7, 8

TYPE_NAME = {DISCOVER: "DISCOVER", OFFER: "OFFER", REQUEST: "REQUEST",
             DECLINE: "DECLINE", ACK: "ACK", NAK: "NAK", RELEASE: "RELEASE",
             INFORM: "INFORM"}

# Options we care about: 1 netmask, 3 router, 6 dns, 12 hostname, 28 broadcast,
# 50 requested address, 51 lease, 54 server id, 61 client id, 60 vendor class.
OPT_MASK, OPT_ROUTER, OPT_DNS, OPT_HOST = 1, 3, 6, 12
OPT_BCAST, OPT_REQIP, OPT_LEASE, OPT_SERVER, OPT_VENDOR = 28, 50, 51, 54, 60
OPT_CLIENT = 61

LOST_TEXT = ("DHCP Race lost. Please re-arm the Installer and reboot the Fetch box")

# FetchTV's OUI. The boxes also send option 61 as a type-0 string naming the
# model and their own address, e.g. b"\x00M616T-0c:56:5c:aa:bb:cc".
FETCH_OUI = b"\x0c\x56\x5c"
FETCH_ID_RE = re.compile(r"^(M6[0-9A-Za-z]{2}T)-([0-9A-Fa-f:.-]{17})$")


def fetch_identity(mac, client_id):
    """Is this a FetchTV box, and which one? None if it is not.

    The identity is the address the box *names itself*: option 61 as a type-0
    string in the "M6xxT-<mac>" shape, naming a MAC in FetchTV's OUI. That is
    what the box calls itself and what is printed on its case. The chaddr of a
    given packet is only the interface it happens to be speaking from - the
    M616T sometimes DHCPs with its WiFi address (28:2e:89:..) and names its
    Ethernet address in the client id. Answering only when chaddr was in the OUI
    meant ignoring half its boots, and keying the box by chaddr meant a box
    discovered on one interface was not recognised on the other.
    """
    if not client_id or mac is None or len(mac) < 6:
        return None
    raw = client_id
    if raw[:1] in (b"\x00", b"\x01"):
        raw = raw[1:]
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    m = FETCH_ID_RE.match(text)
    if not m:
        return None
    try:
        id_mac = mac_bytes(m.group(2))
    except ValueError:
        return None
    if id_mac[:3] != FETCH_OUI:
        return None
    mac_t = mac_text(id_mac)
    model = m.group(1)
    return {"mac": mac_t, "model": model, "client_id": text,
            "label": "%s %s" % (model, mac_t),
            "chaddr": mac_text(mac[:6]),
            "id_matches_mac": id_mac == mac[:6]}

# states
IDLE, RELEASED, OFFERING, WON, OK, LOST, TIMEOUT = (
    "idle", "released", "offering", "won", "ok", "lost", "timeout")


# --- addresses -------------------------------------------------------------

def mac_bytes(text):
    """'aa:bb:cc:dd:ee:ff', 'aa-bb-...' or 'aabb.ccdd.eeff' -> 6 bytes."""
    raw = "".join(ch for ch in (text or "") if ch not in ":-. ").lower()
    if len(raw) != 12:
        raise ValueError("a MAC address is 12 hex digits, e.g. AA:BB:CC:DD:EE:FF")
    try:
        return bytes.fromhex(raw)
    except ValueError:
        raise ValueError("a MAC address is 12 hex digits, e.g. AA:BB:CC:DD:EE:FF")


def mac_text(raw):
    return ":".join("%02x" % b for b in raw[:6])


def _pack_ip(text):
    if not text:
        return b"\x00\x00\x00\x00"
    return ipaddress.IPv4Address(text).packed


def _unpack_ip(raw):
    return str(ipaddress.IPv4Address(raw))


def broadcast_for(ip, mask):
    net = ipaddress.IPv4Network("%s/%s" % (ip, mask or "255.255.255.0"), strict=False)
    return str(net.broadcast_address)


def same_subnet(ip, other, mask):
    try:
        net = ipaddress.IPv4Network("%s/%s" % (ip, mask or "255.255.255.0"),
                                   strict=False)
        return ipaddress.IPv4Address(other) in net
    except (ValueError, ipaddress.AddressValueError):
        return False


def pick_offer_ip(server_ip, mask="255.255.255.0", skip=(), probes=(200, 210, 220, 230,
                                                                  240, 250, 199, 150,
                                                                  180, 99), report=None):
    """A free-looking address on our own subnet - always inside it."""
    return free_offer_ips(server_ip, mask, skip=skip, probes=probes,
                          report=report, count=1)[0]


def free_offer_ips(server_ip, mask="255.255.255.0", skip=(), probes=(200, 210, 220, 230,
                                                                   240, 250, 199, 150,
                                                                   180, 99), report=None,
                   count=6):
    """Free-looking addresses on our own subnet, best first.

    "Free-looking" is all we can honestly say. Three checks, cheapest signal
    first, and none of them can see the router's DHCP pool:

    * a connect to port 1, which nothing listens on, forces an ARP lookup and
      gets a refusal from a live host and silence from a dead one;
    * the local neighbour table afterwards, because a host that answers ARP but
      drops the SYN still proves it exists;
    * the order itself - high host numbers are usually outside a home router's
      pool, so the odds of the router later handing the same address to somebody
      else are lower.

    More than one is needed when several boxes are answered at once: each gets
    its own address, and two boxes with the same lease would be a mess.

    Every candidate is checked against the network it came from, including the
    fallback. An earlier version returned `network_address + 200` unchecked, so
    a /32 mask (the Windows host route for our own address) produced the
    address 200 higher than ours - 10.1.1.146 became an offer of 10.1.2.90.

    `report`, if given, is filled with what was probed and what looked busy.
    """
    net = ipaddress.IPv4Network("%s/%s" % (server_ip, mask or "255.255.255.0"),
                                strict=False)
    if net.prefixlen > 30:                 # nothing to hand out in a /31 or /32
        net = ipaddress.IPv4Network("%s/24" % server_ip, strict=False)
    skip = {str(ipaddress.IPv4Address(s)) for s in skip if s}
    hosts = [net.network_address + n for n in probes]
    # Small networks (/25../30): fall back to every usable host, highest first.
    if not any(h in net and h not in (net.network_address, net.broadcast_address)
               for h in hosts):
        hosts = list(net.hosts())[::-1]
    usable = [str(c) for c in hosts
              if c in net and c not in (net.network_address, net.broadcast_address)
              and str(c) != server_ip and str(c) not in skip]
    if not usable:
        return [str(net.network_address + 1)]
    busy = _probe(usable, timeout=0.15)
    arp = _arp_neighbours()
    arp_busy = {a for a in usable if a in arp}
    busy_all = busy | arp_busy
    free = [a for a in usable if a not in busy_all]
    if report is not None:
        report.update({"probed": len(usable), "busy": sorted(busy),
                       "arp": sorted(arp_busy), "chosen": (free or usable)[0],
                       "note": ("picked the first candidate - all %d looked busy"
                                % len(usable)) if not free else ""})
    # Nothing looked free: still answer with usable hosts, never an off-subnet
    # one, and say so in the log.
    return (free or usable)[:count]


def _probe(addrs, timeout=0.15):
    """{addr} that something answers for, all asked at once.

    One non-blocking connect per address to port 1: nothing listens there, so a
    live host sends a refusal and a dead one says nothing. All the connects wait
    on a single select, so ten candidates cost the same 150 ms as one.
    """
    busy, socks = set(), {}
    try:
        for addr in addrs:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            rc = s.connect_ex((addr, 1))
            if rc == 0 or rc in (10061, 111, 61):
                busy.add(addr)
                s.close()
                continue
            socks[addr] = s
        deadline = time.monotonic() + timeout
        while socks:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            _, writable, _ = select.select([], list(socks.values()), [], left)
            if not writable:
                break
            for addr, s in list(socks.items()):
                if s in writable:
                    err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if err in (0, 10061, 111, 61):
                        busy.add(addr)
                    del socks[addr]
                    try:
                        s.close()
                    except OSError:
                        pass
    except OSError:
        pass
    finally:
        for s in socks.values():
            try:
                s.close()
            except OSError:
                pass
    return busy


def _poke_subnet(server_ip, mask="255.255.255.0", timeout=0.35, batch=64):
    """Make the kernel ARP for every host on the subnet, so they show in the table.

    One non-blocking TCP connect per address to port 1, in batches so a /24 does
    not open 254 sockets at once. Nothing is sent that a ping sweep would not
    send, and nothing answers this but the machines that are there.
    """
    net = ipaddress.IPv4Network("%s/%s" % (server_ip, mask or "255.255.255.0"),
                                strict=False)
    if net.num_addresses - 2 > 1024:       # a /8 is not a LAN sweep: skip before
        return 0                           # enumerating sixteen million addresses
    hosts = [str(h) for h in net.hosts() if str(h) != server_ip]
    done = 0
    for start in range(0, len(hosts), batch):
        socks = []
        for addr in hosts[start:start + batch]:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            try:
                s.connect_ex((addr, 1))
            except OSError:
                pass
            socks.append(s)
        try:
            select.select([], socks, [], timeout)
        except OSError:
            pass
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        done += len(socks)
    return done


def _in_use(addr, timeout=0.15):
    """True if something on the LAN answers for `addr`."""
    return addr in _probe([addr], timeout=timeout)


def _iphlp_table():
    """{ip: mac} from GetIpNetTable - the ARP cache without spawning arp.exe.

    Polled every few seconds in discovery, so the difference between a
    subprocess and an api call is the difference between a tidy log and a
    flicker on the machine. None if the call is not available.
    """
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        iphlp = ctypes.windll.iphlpapi
        size = wintypes.ULONG(0)
        # First call sizes the buffer. ERROR_INSUFFICIENT_BUFFER (122) expected.
        iphlp.GetIpNetTable(None, ctypes.byref(size), False)
        if not size.value:
            return None
        buf = ctypes.create_string_buffer(size.value)
        rc = iphlp.GetIpNetTable(buf, ctypes.byref(size), False)
        if rc != 0:
            return None
        raw = buf.raw
        count = struct.unpack_from("<I", raw, 0)[0]
        out = {}
        # MIB_IPNETROW: dwIndex, dwPhysAddrLen, bPhysAddr[8], dwAddr, dwType
        off, row = 4, 24
        for i in range(min(count, 4096)):
            base = off + i * row
            if base + row > len(raw):
                break
            _idx, alen, phys, addr, atype = struct.unpack_from("<II8sII", raw, base)
            if alen not in (6, 8) or atype in (1, 2):   # other, invalid
                continue
            mac = ":".join("%02x" % b for b in phys[:6])
            if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                continue
            ip = socket.inet_ntoa(struct.pack("<I", addr))
            out[ip] = mac
        return out
    except Exception:                          # noqa: BLE001
        return None


def _wpcap_path():
    """Where wpcap.dll is, on this Windows.

    Npcap installs into System32\\Npcap and does not put that folder on PATH by
    default, so a bare WinDLL("wpcap.dll") fails on a machine where Wireshark
    works perfectly well. Look in the places Npcap and WinPcap install to.
    """
    root = os.environ.get("SystemRoot", r"C:\Windows")
    cands = []
    for sub in ("System32", "SysWOW64"):
        cands.append(os.path.join(root, sub, "Npcap", "wpcap.dll"))
        cands.append(os.path.join(root, sub, "wpcap.dll"))
    for progs in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                  os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
        cands.append(os.path.join(progs, "Wireshark", "wpcap.dll"))
    for p in cands:
        try:
            if os.path.exists(p):
                return p
        except OSError:
            continue
    return "wpcap.dll"                       # let the loader search PATH


def _wpcap_devices(head):
    """[(name, description, [ipv4...], flags)] from a pcap_if_t linked list.

    Laid out by hand: pcap_if_t is next/name/description/addresses/flags and
    pcap_addr_t is next/addr/netmask/broadaddr/dstaddr, all pointers. Only the
    IPv4 addresses are wanted; their sockaddr is the usual sin_family/sin_port/
    sin_addr in the first 8 bytes.
    """
    import ctypes
    out = []
    p = head
    while p:
        nxt, name_p, desc_p, addrs, flags = struct.unpack_from(
            "<QQQQI", ctypes.string_at(p, 40), 0)
        name = ctypes.string_at(name_p).decode("ascii", "replace") if name_p else ""
        desc = ctypes.string_at(desc_p).decode("ascii", "replace") if desc_p else ""
        ips = []
        a = addrs
        guard = 0
        while a and guard < 64:                # a broken list must not spin
            guard += 1
            anxt, addr_p = struct.unpack_from("<QQ", ctypes.string_at(a, 16), 0)
            if addr_p:
                sa = ctypes.string_at(addr_p, 16)
                if struct.unpack_from("<H", sa, 0)[0] == 2:      # AF_INET
                    ips.append(socket.inet_ntoa(sa[4:8]))
            a = anxt
        out.append((name, desc, ips, flags))
        p = nxt
    return out


def _arp_table():
    """{ip: normalised mac} from the local neighbour table.

    A host whose firewall drops the probe's SYN still answers ARP, so it is in
    here anyway; and when a DNS query arrives from an address we did not lease,
    this table says which MAC it came from - the difference between "some host
    on the LAN" and "the box we are racing, at the router's address".
    """
    out = {}
    if os.name == "nt":
        fast = _iphlp_table()
        if fast:
            return fast
        try:
            r = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                               timeout=15,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except Exception:                      # noqa: BLE001
            return out
        for line in (r.stdout or "").splitlines():
            f = line.split()
            if len(f) < 2:
                continue
            try:
                ipaddress.IPv4Address(f[0])
            except ValueError:
                continue
            raw = f[1].lower().replace("-", ":")
            if raw in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                continue
            try:
                out[f[0]] = mac_text(mac_bytes(raw))
            except ValueError:
                continue
        return out
    try:
        with open("/proc/net/arp") as fh:
            rows = fh.read().splitlines()[1:]
    except OSError:
        return out
    for line in rows:
        f = line.split()
        if len(f) < 4 or f[3] == "00:00:00:00:00:00":
            continue
        try:
            flags = int(f[2], 16)
        except ValueError:
            flags = 2
        if not flags & 0x2:                    # incomplete: nobody answered
            continue
        try:
            out[f[0]] = mac_text(mac_bytes(f[3]))
        except ValueError:
            continue
    return out


def _arp_neighbours():
    """Addresses in the local neighbour table that have a real MAC."""
    return set(_arp_table())


# --- packets ---------------------------------------------------------------

def _option(code, data):
    return bytes([code, len(data)]) + data


def build(msgtype, xid, mac, server_ip="0.0.0.0", yiaddr="0.0.0.0", ciaddr="0.0.0.0",
          mask=None, gateway=None, dns=(), lease=0, broadcast=True, domain=None,
          client_id=None):
    """One DHCP message, prebuilt so the reply path costs a single sendto."""
    opts = [_option(53, bytes([msgtype]))]
    if server_ip and server_ip != "0.0.0.0":
        opts.append(_option(OPT_SERVER, _pack_ip(server_ip)))
    if client_id:
        opts.append(_option(OPT_CLIENT, client_id))
    if lease:
        opts += [_option(OPT_LEASE, struct.pack("!I", lease)),
                 _option(58, struct.pack("!I", max(lease // 2, 60))),
                 _option(59, struct.pack("!I", max(lease * 7 // 8, 90)))]
    if mask:
        opts.append(_option(OPT_MASK, _pack_ip(mask)))
    if gateway:
        opts.append(_option(OPT_ROUTER, _pack_ip(gateway)))
    if dns:
        opts.append(_option(OPT_DNS, b"".join(_pack_ip(d) for d in dns)))
    if broadcast and mask and yiaddr != "0.0.0.0":
        opts.append(_option(OPT_BCAST, _pack_ip(broadcast_for(yiaddr, mask))))
    if domain:
        opts.append(_option(15, domain.encode("ascii", "replace")))
    header = (bytes([BOOTREPLY, 1, 6, 0])
              + struct.pack("!I", xid & 0xFFFFFFFF)
              + struct.pack("!HH", 0, 0x8000 if broadcast else 0)
              + _pack_ip(ciaddr) + _pack_ip(yiaddr) + b"\x00" * 4 + b"\x00" * 4
              + mac[:6] + b"\x00" * 10 + b"\x00" * 64 + b"\x00" * 128)
    return header + MAGIC + b"".join(opts) + b"\xff"


def build_release(mac, server_ip, ciaddr="0.0.0.0", client_id=None):
    """A DHCPRELEASE with the box's chaddr, sent to the LAN.

    Keyed on client-id when we send one, because that is what most servers index
    leases by; chaddr alone is the fallback they all accept.
    """
    opts = [_option(53, bytes([RELEASE])), _option(OPT_SERVER, _pack_ip(server_ip))]
    if client_id:
        opts.append(_option(OPT_CLIENT, client_id))
    header = (bytes([BOOTREQUEST, 1, 6, 0])
              + struct.pack("!I", 0) + struct.pack("!HH", 0, 0x8000)
              + _pack_ip(ciaddr) + b"\x00" * 4 + b"\x00" * 4 + b"\x00" * 4
              + mac[:6] + b"\x00" * 10 + b"\x00" * 64 + b"\x00" * 128)
    return header + MAGIC + b"".join(opts) + b"\xff"


def parse(data):
    """Decode a BOOTP/DHCP message into plain fields, or None."""
    if len(data) < 240 or data[236:240] != MAGIC:
        return None
    hlen = data[2]
    if hlen < 6 or hlen > 16:
        return None
    raw_opts = data[240:]
    opts, i = {}, 0
    while i < len(raw_opts):
        code = raw_opts[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(raw_opts):
            break
        length = raw_opts[i + 1]
        value = raw_opts[i + 2:i + 2 + length]
        if len(value) != length:
            break
        # Repeated options (55, 61) are concatenated: we only read single-value
        # ones, so the collapse is harmless and keeps the parser short.
        opts[code] = opts.get(code, b"") + value
        i += 2 + length
    return {
        "op": data[0],
        "xid": struct.unpack("!I", data[4:8])[0],
        "flags": struct.unpack("!H", data[10:12])[0],
        "ciaddr": _unpack_ip(data[12:16]),
        "yiaddr": _unpack_ip(data[16:20]),
        "siaddr": _unpack_ip(data[20:24]),
        "giaddr": _unpack_ip(data[24:28]),
        "mac": data[28:28 + hlen],
        "opts": opts,
        "msgtype": (opts.get(53) or b"\x00")[0],
        "server_id": _unpack_ip(opts[OPT_SERVER]) if OPT_SERVER in opts else None,
        "requested": _unpack_ip(opts[OPT_REQIP]) if OPT_REQIP in opts else None,
        "hostname": opts.get(OPT_HOST, b"").decode("ascii", "replace"),
        "vendor": opts.get(OPT_VENDOR, b"").decode("ascii", "replace"),
        "client_id": opts.get(OPT_CLIENT),
    }


# --- the race --------------------------------------------------------------

class DhcpRace:
    """Answer DHCP for one MAC - or for any Fetch box - and say who came to us.

    The receive path is a dedicated thread doing blocking recvfrom/sendto, not
    an asyncio callback. On Windows the proactor hands datagrams to the loop
    through an IOCP completion, which is exactly the kind of scheduling delay
    that loses a millisecond race; a thread blocked in the kernel wakes, sends
    and is done. Events are queued and flushed on the loop afterwards, so the
    log write never sits between the DISCOVER and the OFFER either.

    `mac` is the designated target. It may be None while `any_fetch` is on, in
    which case any box that is in FetchTV's OUI and names itself in option 61
    is answered and listed; the operator picks one of those (or types a MAC) to
    become the target for an install.
    """

    def __init__(self, events, mac=None, server_ip=None, gateway=None, offer_ip=None,
                 mask=None, lease=3600, seconds=90.0, preack=True, bind="0.0.0.0",
                 port=67, client_port=68, box_ip=None, target=None, nak_retry=True,
                 nak_cap=10, any_fetch=False, known_boxes=None):
        self.events = events
        self.mac = mac_bytes(mac) if mac else None
        self.mac_text = mac_text(self.mac) if self.mac else ""
        self.server_ip = server_ip
        self.gateway = gateway
        self.mask = _sane_mask(mask, events)
        self.offer_ip = offer_ip
        self.box_ip = box_ip              # where the box is now, if the caller knows
        self.lease = lease
        self.seconds = seconds
        self.preack = preack
        self.any_fetch = bool(any_fetch)
        # Losing the REQUEST is not the end: a DHCPNAK is the one message that
        # makes a client in REQUESTING throw the winner's offer away and start
        # over, which turns one coin flip per boot into several.
        self.nak_retry = nak_retry
        self.nak_cap = nak_cap
        self.nak_retries = 0
        self.bind = bind
        self.port = port
        self.client_port = client_port
        # Where replies go. Broadcast in the field; a test binds a loopback
        # socket here instead of pretending to own the LAN.
        self.target = target
        self.client_id = (b"\x01" + self.mac[:6]) if self.mac else b""
        self.broadcast = broadcast_for(server_ip, self.mask)

        self.state = IDLE
        self.note = ""
        self.recv_sock = None
        self.send_sock = None
        self.thread = None
        self.stop_evt = threading.Event()
        self.logq = []
        self.loop = None
        self.deadline = 0.0
        self.watcher = None
        self.housekeeper = None
        self.timers = []
        self.sent = 0
        self.seen = 0
        self.discoveries = 0
        self.others = 0
        self.lost_to = None
        self.client_ip = None
        self.naks = 0
        self.losses = 0
        self.ignored_requested = None
        self.last_discover = 0.0
        self.reply_ms = None
        self.tmpl = {}
        self.learned_client_id = None
        self.rx_tid = None
        self.send_port = None             # our own source port, to spot looped-back packets
        self.other_samples = {}
        self.other_dns = None
        self.pool = []                    # free-looking addresses, best first
        self.addr_for = {}                # mac -> address we are offering it
        self.candidates = {}              # mac -> Fetch box seen only by ARP
        self.aliases = {}                 # chaddr text -> the box's identity mac
        self.arpsniff = None
        self._sweep_at = 0.0
        self._arp_q = []
        self.boxes = {}                   # mac -> what we know about that Fetch box
        self.boxes_rev = 0
        for rec in (known_boxes or []):
            try:
                m = mac_text(mac_bytes(rec.get("mac")))
            except (ValueError, AttributeError):
                continue
            self.boxes[m] = {"mac": m, "model": rec.get("model") or "M6xxT",
                             "client_id": rec.get("client_id") or "",
                             "label": rec.get("label") or "%s %s" % (rec.get("model") or "M6xxT", m),
                             "ip": rec.get("ip"), "acks": rec.get("acks") or 0,
                             "first_seen": rec.get("first_seen"), "last_seen": rec.get("last_seen"),
                             "seen": False}

    # -- lifecycle ---------------------------------------------------------
    async def start(self):
        self.loop = asyncio.get_running_loop()
        skip = [s for s in (self.gateway, self.box_ip) if s]
        if not self.offer_ip or self.any_fetch:
            report = {}
            pool = free_offer_ips(self.server_ip, self.mask, skip=skip, report=report)
            self.pool = list(pool)
            self.events.log("dhcp_offer_pick", offer=self.offer_ip or pool[0],
                            mask=self.mask, probed=report.get("probed"),
                            busy=report.get("busy"), arp=report.get("arp"),
                            pool=pool[:4], note=report.get("note", ""))
        if self.offer_ip and not same_subnet(self.server_ip, self.offer_ip, self.mask):
            # Never hand out an address the box could not reach us on.
            given, self.offer_ip = self.offer_ip, None
            self.events.log("dhcp_offer_outside", given=given, mask=self.mask,
                            note="offer %s is outside %s/%s" % (given, self.server_ip,
                                                               self.mask))
        if not self.offer_ip:
            if not self.pool:
                self.pool = free_offer_ips(self.server_ip, self.mask, skip=skip)
            self.offer_ip = self.pool[0]
        if self.offer_ip not in self.pool:
            self.pool.insert(0, self.offer_ip)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            # Bound to our LAN address, so the offer leaves the right interface
            # on a multi-homed PC even though the receive socket is wildcard.
            sock.bind((self.server_ip, 0))
        except OSError:
            sock.bind(("0.0.0.0", 0))
        sock.setblocking(False)
        self.send_sock = sock
        self.send_port = sock.getsockname()[1]

        recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        recv.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        recv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        recv.bind((self.bind, self.port))
        recv.settimeout(0.25)
        self.recv_sock = recv

        self.stop_evt.clear()
        self.rx_tid = None
        self.thread = threading.Thread(target=self._receive_loop, name="dhcp-rx",
                                       daemon=True)
        self.thread.start()

        self.deadline = self.loop.time() + self.seconds
        if self.mac is not None:
            self.release()
            self._set(RELEASED, "spoofed a DHCPRELEASE from the box; offering %s in "
                                "%s, gateway %s, DNS %s"
                                % (self.offer_ip, self.mask, self.gateway or "unknown",
                                   self.server_ip))
        else:
            self._set(RELEASED, "listening for any Fetch box (0c:56:5c, M6xxT-...) - "
                                "offering %s in %s, gateway %s, DNS %s"
                                % (self.offer_ip, self.mask, self.gateway or "unknown",
                                   self.server_ip))
        self.watcher = self.loop.create_task(self._watch())
        self.housekeeper = self.loop.create_task(self._housekeep())
        if self.any_fetch:
            # A box with a static address never speaks DHCP, but it still ARPs
            # for its gateway on boot. Sniff that where the OS allows it...
            self.arpsniff = threading.Thread(target=self._arp_sniff_loop,
                                             name="dhcp-arp", daemon=True)
            self.arpsniff.start()
            # ...and sweep the subnet now and then, because on Windows the only
            # view of ARP is the neighbour table.
            self._sweep_at = time.time() + 3.0
            self._scan_candidates(sweep=False)      # table only, no stall at arm time
        return self

    async def stop(self):
        self.stop_evt.set()
        for handle in [self.watcher, self.housekeeper] + list(self.timers):
            if handle is not None:
                handle.cancel()
        self.watcher, self.housekeeper, self.timers = None, None, []
        if self.thread is not None:
            # Closed from the loop thread: the blocked recvfrom returns when the
            # socket goes away, so the join cannot hang on the timeout.
            self.thread.join(timeout=1.0)
            self.thread = None
        for sock in (self.recv_sock, self.send_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        if self.arpsniff is not None:
            self.arpsniff.join(timeout=1.0)
            self.arpsniff = None
        self.recv_sock = self.send_sock = None
        self._flush()

    def forget(self):
        """Drop the discovered boxes (the operator pressed Forget)."""
        self.boxes = {}
        self.boxes_rev += 1

    def _receive_loop(self):
        """The whole hot path: wake, decide, send, then hand the log to the loop."""
        sock = self.recv_sock
        self.rx_tid = threading.get_ident()
        while not self.stop_evt.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._handle(data, addr)
            except Exception as exc:           # noqa: BLE001 - never kill the thread
                self._queue("dhcp_handler_error", error=repr(exc))
            if self.logq and self.loop is not None:
                try:
                    self.loop.call_soon_threadsafe(self._flush)
                except RuntimeError:           # loop already closed: shutting down
                    break

    async def _watch(self):
        await asyncio.sleep(self.seconds)
        if self.state in (WON, OK):
            return
        if self.state == LOST:
            # The window stays open so a power-cycle is a retry, not a restart.
            if "still armed" not in self.note:
                self.note = "%s  (still armed: power-cycle the box to race again)" \
                            % self.note
            return
        who = self.mac_text or "any Fetch box"
        if self.seen == 0:
            self._set(TIMEOUT, "nothing heard from %s in %ds - is the box powered on "
                               "and on this LAN segment?" % (who, int(self.seconds)))
        else:
            self._set(TIMEOUT, "the box spoke %d time(s) but never took our lease "
                               "within %ds" % (self.seen, int(self.seconds)))

    async def _housekeep(self):
        """Re-spoof the RELEASE while waiting, so the next boot starts clean.

        A box whose lease is valid does not DISCOVER. If the operator re-arms
        instead of rebooting, or reboots twice, the router's record has to be
        gone each time or the box INIT-REBOOTs into the router's arms.

        Only for a designated MAC: releasing a lease for every Fetch box on the
        LAN would be rude, and a box whose MAC we were never told cannot have a
        release spoofed for it anyway.
        """
        while not self.stop_evt.is_set():
            await asyncio.sleep(5.0)
            if self.any_fetch:
                # Off the loop: the sweep opens sockets and takes a second.
                self.loop.run_in_executor(None, self._scan_candidates)
            # Only while the box has not spoken yet. Once it has a lease -
            # ours or the router's - re-releasing would delete the lease the
            # box is actually using, and the box does a full DISCOVER on every
            # boot anyway, so there is nothing to gain from it after this.
            if self.state == RELEASED and self.mac is not None:
                self.release(quiet=True)

    # -- logging (never from the receive thread) ---------------------------
    def _queue(self, kind, **fields):
        """Log from any thread: the receive thread hands it to the loop, and
        everyone else (note_dns on the DNS handler, the timer tasks) writes
        directly, because they are already on the loop thread where EventLog
        lives. Getting that wrong is how the DHCP events ended up batched and
        replayed whenever the next packet arrived."""
        if self.thread is None or threading.get_ident() != self.rx_tid:
            self.events.log(kind, **fields)
        else:
            self.logq.append((kind, fields))

    def _flush(self):
        q, self.logq = self.logq, []
        for kind, fields in q:
            self.events.log(kind, **fields)

    # -- sending -----------------------------------------------------------
    def _tmpl(self, mt, macb):
        """One rendered reply per (MAC, message type), patched in place after.

        The pcap of the first field run shows the router completing a full
        DISCOVER->OFFER->REQUEST round trip inside 2 ms, so the offer is bytes
        on a shelf with holes for xid and yiaddr rather than DHCP option
        serialisation inside the race window.
        """
        key = (macb, mt)
        base = self.tmpl.get(key)
        if base is None:
            if mt == NAK:
                pkt = build(NAK, 0, macb, self.server_ip, "0.0.0.0")
            else:
                pkt = build(mt, 0, macb, self.server_ip, self.offer_ip,
                            mask=self.mask, gateway=self.gateway,
                            dns=[self.server_ip], lease=self.lease)
            base = self.tmpl[key] = bytes(pkt)
        return base

    def _packet(self, mt, xid, macb=None, yiaddr=None):
        macb = macb or self.mac
        if macb is None:
            return None
        buf = bytearray(self._tmpl(mt, macb))
        buf[4:8] = struct.pack("!I", xid & 0xFFFFFFFF)
        if yiaddr and mt != NAK:
            buf[16:20] = _pack_ip(yiaddr)
        return bytes(buf)

    def _emit(self, data, addr=None):
        sock = self.send_sock
        if sock is None:
            return False
        try:
            sock.sendto(data, addr or self.target
                        or (self.broadcast, self.client_port))
            self.sent += 1
            return True
        except OSError as exc:
            self._queue("dhcp_send_failed", error=str(exc))
            return False

    def release(self, quiet=False):
        """Spoof a DHCPRELEASE with the box's identity.

        A RELEASE is a client->server message: destination port 67, unlike
        OFFER and ACK which go to the client on 68. The pcap of the third run
        shows seven of these going to :68, where nothing listens - the router
        never saw a single one. Sent to the server both ways: unicast to the
        server id, and broadcast, because some servers only listen for
        broadcasts.
        """
        if self.mac is None:
            return
        pkt = build_release(self.mac, self.gateway or "0.0.0.0",
                            ciaddr=self.box_ip or "0.0.0.0", client_id=self.client_id)
        if self.target is not None:            # test wiring
            self._emit(pkt)
        else:
            if self.gateway and self.gateway != "0.0.0.0":
                self._emit(pkt, (self.gateway, self.port))
            self._emit(pkt, (self.broadcast, self.port))
        if not quiet:
            self._queue("dhcp_release", mac=self.mac_text,
                        server=self.gateway, port=self.port,
                        ciaddr=self.box_ip or "0.0.0.0")

    def _offer(self, macb, xid, yiaddr=None):
        pkt = self._packet(OFFER, xid, macb, yiaddr or self.addr_for.get(mac_text(macb)))
        if pkt is None:
            return None
        self._emit(pkt)
        return pkt

    def _ack(self, macb, xid, yiaddr, msgtype=ACK):
        pkt = self._packet(msgtype, xid, macb, yiaddr)
        if pkt is None:
            return None
        self._emit(pkt)
        return pkt

    def _nak(self, macb, xid):
        pkt = self._packet(NAK, xid, macb)
        if pkt is None:
            return None
        self._emit(pkt)
        return pkt

    # -- boxes that never speak DHCP ---------------------------------------
    def _arp_candidate(self, mac_t, ip):
        """A FetchTV OUI seen only by ARP: probably a static address."""
        try:
            if mac_bytes(mac_t)[:3] != FETCH_OUI:
                return
        except ValueError:
            return
        if not ip or ip == "0.0.0.0" or ip == self.server_ip:
            return
        known = self.boxes.get(mac_t)
        if known is not None and known.get("client_id"):
            return                            # it does DHCP; not a static box
        now = time.time()
        off = bool(self.mask) and not same_subnet(self.server_ip, ip, self.mask)
        note = ("Candidate Fetch box %s %s (ARP only - no DHCP; probably a static "
                "%s)" % (mac_t, ip, "address on another subnet" if off
                         else "address"))
        rec = self.candidates.get(mac_t)
        if rec is None:
            self.candidates[mac_t] = {"mac": mac_t, "ip": ip, "first_seen": now,
                                      "last_seen": now, "logged": now}
            self._post("dhcp_candidate", mac=mac_t, ip=ip, client=ip, note=note)
            return
        rec["last_seen"] = now
        if rec.get("ip") != ip:
            # One box can sit under several addresses in a stale neighbour table
            # (its old leases). Track the latest, but do not fill the log with
            # the flapping: one line per MAC per half minute at most.
            rec["ip"] = ip
            if now - rec.get("logged", 0) > 30:
                rec["logged"] = now
                self._post("dhcp_candidate", mac=mac_t, ip=ip, client=ip, note=note)

    def _post(self, kind, **fields):
        """Log from a thread that is neither the receive thread nor the loop."""
        if self.loop is not None and self.thread is not None:
            try:
                # call_soon_threadsafe takes positional args only: bind the
                # keyword fields in a closure.
                self.loop.call_soon_threadsafe(
                    lambda k=kind, f=fields: self.events.log(k, **f))
                return
            except RuntimeError:
                pass
        self.events.log(kind, **fields)

    def _scan_candidates(self, sweep=True):
        """Look for FetchTV MACs in the neighbour table (and poke it now and then)."""
        now = time.time()
        if sweep and now >= self._sweep_at:
            self._sweep_at = now + 20.0
            try:
                _poke_subnet(self.server_ip, self.mask)
            except Exception:                  # noqa: BLE001 - best effort only
                pass
        try:
            table = _arp_table()
        except Exception:                      # noqa: BLE001
            return
        for ip, mac in table.items():
            self._arp_candidate(mac, ip)

    def _arp_frame(self, frame):
        """Read one Ethernet frame: a FetchTV box ARPing is a candidate.

        The box's address may be on another subnet than ours - that is exactly
        the case the neighbour table cannot see, so nothing here compares the
        sender address with our own network. Any ARP with a FetchTV sender MAC
        and a real sender address counts: the announcement at boot, the probe
        for its gateway, or a reply to somebody else's request.
        """
        if len(frame) < 42:
            return
        htype, ptype, hlen, plen, _op = struct.unpack("!HHBBH", frame[14:22])
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
            return
        sha = frame[22:28]
        if sha[:3] != FETCH_OUI:
            return
        spa = socket.inet_ntoa(frame[28:32])
        if spa == "0.0.0.0":
            return                            # duplicate-address probe: no address yet
        self._arp_candidate(mac_text(sha), spa)

    def _arp_sniff_loop(self):
        """Passive ARP listener: AF_PACKET on Linux, Npcap's wpcap on Windows."""
        if hasattr(socket, "AF_PACKET"):
            self._arp_sniff_packet()
        elif os.name == "nt":
            self._arp_sniff_wpcap()

    def _arp_sniff_packet(self):
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                              socket.htons(0x0806))
        except OSError:
            return
        s.settimeout(0.5)
        try:
            while not self.stop_evt.is_set():
                try:
                    frame, _addr = s.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                self._arp_frame(frame)
        finally:
            try:
                s.close()
            except OSError:
                pass

    # --- Windows: Npcap -----------------------------------------------------
    def _arp_sniff_wpcap(self):
        """ARP off the wire through Npcap's wpcap.dll.

        Npcap is the only way to see ARP on Windows without a driver of our own,
        and the installer machine already has it (Wireshark is how these
        captures were taken). Every up adapter with an IPv4 address is opened
        with a compiled "arp" filter and a small snaplen, so the cost is a
        broadcast frame every so often rather than a copy of all traffic.
        """
        import ctypes
        path = _wpcap_path()
        try:
            # Packet.dll sits next to wpcap.dll and is not on PATH either.
            if os.path.dirname(path) and hasattr(os, "add_dll_directory"):
                os.add_dll_directory(os.path.dirname(path))
        except OSError:
            pass
        try:
            wpcap = ctypes.WinDLL(path)
        except OSError:
            self._post("dhcp_arp_npcap", note="wpcap.dll not found - ARP sniffing "
                       "is limited to the neighbour table")
            return
        try:
            wpcap.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.c_void_p),
                                               ctypes.c_char_p]
            wpcap.pcap_findalldevs.restype = ctypes.c_int
            wpcap.pcap_freealldevs.argtypes = [ctypes.c_void_p]
            wpcap.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int,
                                             ctypes.c_int, ctypes.c_int,
                                             ctypes.c_char_p]
            wpcap.pcap_open_live.restype = ctypes.c_void_p
            wpcap.pcap_compile.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                           ctypes.c_char_p, ctypes.c_int,
                                           ctypes.c_uint32]
            wpcap.pcap_setfilter.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            wpcap.pcap_next_ex.argtypes = [ctypes.c_void_p,
                                           ctypes.POINTER(ctypes.c_void_p),
                                           ctypes.POINTER(ctypes.c_void_p)]
            wpcap.pcap_next_ex.restype = ctypes.c_int
            wpcap.pcap_close.argtypes = [ctypes.c_void_p]
            wpcap.pcap_geterr.argtypes = [ctypes.c_void_p]
            wpcap.pcap_geterr.restype = ctypes.c_char_p
        except AttributeError:
            self._post("dhcp_arp_npcap", note="wpcap.dll is not Npcap/WinPcap - "
                       "ARP sniffing is limited to the neighbour table")
            return

        errbuf = ctypes.create_string_buffer(512)
        alldevs = ctypes.c_void_p()
        if wpcap.pcap_findalldevs(ctypes.byref(alldevs), errbuf) != 0:
            self._post("dhcp_arp_npcap", note="pcap_findalldevs failed: %s"
                       % errbuf.value.decode("ascii", "replace"))
            return
        try:
            devs = _wpcap_devices(alldevs.value)
        finally:
            try:
                wpcap.pcap_freealldevs(alldevs)
            except Exception:                  # noqa: BLE001
                pass

        # The adapter holding the installer's LAN address comes first, but every
        # other adapter with an IPv4 address is watched too: a box on another
        # subnet is still on the wire of whichever NIC it is plugged into.
        ordered = sorted(devs, key=lambda d: (self.server_ip not in d[2],))
        opened = 0
        threads = []
        names = []
        for name, desc, ips, flags in ordered:
            if not ips or flags & 1:           # no IPv4, or the loopback device
                continue
            if flags & 0x60 == 0x40:           # cable out / Wi-Fi not connected
                continue
            if all(ip.startswith(("127.", "169.254.")) for ip in ips):
                continue
            h = wpcap.pcap_open_live(name.encode("ascii", "replace"), 128, 0,
                                     200, errbuf)
            if not h:
                continue
            prog = ctypes.create_string_buffer(16)     # struct bpf_program
            if wpcap.pcap_compile(h, prog, b"arp", 1, 0xFFFFFFFF) == 0:
                wpcap.pcap_setfilter(h, prog)
            t = threading.Thread(target=self._wpcap_read, args=(wpcap, h, desc),
                                 name="arp-wpcap", daemon=True)
            t.start()
            threads.append(t)
            opened += 1
            names.append(desc or name)
        if opened:
            listed = ", ".join(names[:3])
            if len(names) > 3:
                listed += " and %d more" % (len(names) - 3)
            self._post("dhcp_arp_npcap", device=",".join(names),
                       note="listening for ARP on %s" % listed)
        else:
            self._post("dhcp_arp_npcap", note="no adapter could be opened for ARP "
                       "sniffing (Npcap needs an Administrator)")
        while not self.stop_evt.is_set():
            time.sleep(0.2)
        for t in threads:
            t.join(timeout=1.5)

    def _wpcap_read(self, wpcap, handle, desc):
        import ctypes
        hdr = ctypes.c_void_p()
        data = ctypes.c_void_p()
        try:
            while not self.stop_evt.is_set():
                rc = wpcap.pcap_next_ex(handle, ctypes.byref(hdr),
                                        ctypes.byref(data))
                if rc == 1:
                    if hdr.value and data.value:
                        caplen = struct.unpack_from(
                            "<I", ctypes.string_at(hdr.value, 12), 8)[0]
                        self._arp_frame(ctypes.string_at(data.value,
                                                         min(caplen, 128)))
                elif rc == 0:
                    continue
                elif rc == -2:                 # savefile end
                    break
                else:
                    msg = wpcap.pcap_geterr(handle)
                    self._post("dhcp_arp_npcap", note="ARP capture on %s stopped: %s"
                               % (desc, (msg or b"").decode("ascii", "replace")))
                    break
        except Exception as exc:               # noqa: BLE001 - never kill the race
            self._post("dhcp_arp_npcap", note="ARP capture on %s failed: %r"
                       % (desc, exc))
        finally:
            try:
                wpcap.pcap_close(handle)
            except Exception:                  # noqa: BLE001
                pass

    # -- who to answer -----------------------------------------------------
    def _who(self, mtext):
        """The box a chaddr belongs to: its client-id identity, else itself.

        The M616T speaks DHCP from its WiFi address on some boots while naming
        its Ethernet address in option 61. Everything that asks "is this our
        box?" goes through here, so the answer does not depend on which
        interface it picked this time.
        """
        return self.aliases.get(mtext, mtext)

    def _primary(self, mtext):
        """Is this the box the operator is installing on (or nobody yet)?"""
        return self.mac is None or self._who(mtext) == self.mac_text

    def _accepts(self, macb, ident):
        if self.mac is not None:
            if macb[:6] == self.mac[:6]:
                return True
            # Same box, another interface: its client id names the address the
            # operator selected.
            if ident is not None and ident["mac"] == self.mac_text:
                return True
        return bool(self.any_fetch and ident is not None)

    def _addr_for(self, mtext, requested=None):
        """The address this box should get: its own if it asked for a local one."""
        if requested and requested != "0.0.0.0" \
                and same_subnet(self.server_ip, requested, self.mask):
            self.addr_for[mtext] = requested
            return requested
        if mtext in self.addr_for:
            return self.addr_for[mtext]
        taken = set(self.addr_for.values())
        if self.mac_text and mtext == self.mac_text and self.offer_ip \
                and self.offer_ip not in taken:
            ip = self.offer_ip
        else:
            cands = [self.offer_ip] + list(self.pool)
            ip = next((a for a in cands if a and a not in taken), None)
            if ip is None:
                ip = pick_offer_ip(self.server_ip, self.mask,
                                   skip=sorted(taken | {self.server_ip}))
        self.addr_for[mtext] = ip
        return ip

    def _note_box(self, ident, addr):
        """Record a Fetch box we have seen; log it the first time."""
        m = ident["mac"]
        rec = self.boxes.get(m)
        now = time.time()
        if rec is None:
            rec = {"mac": m, "model": ident["model"], "label": ident["label"],
                   "client_id": ident["client_id"], "ip": None, "acks": 0,
                   "first_seen": now, "last_seen": now, "seen": True}
            self.boxes[m] = rec
            self.candidates.pop(m, None)      # it does DHCP after all
            self.boxes_rev += 1
            self._queue("dhcp_found", mac=m, model=ident["model"], label=ident["label"],
                        client=addr[0],
                        note="found Fetch box %s (client id %s)"
                             % (ident["label"], ident["client_id"]))
            return rec
        changed = False
        for key in ("model", "label", "client_id"):
            if rec.get(key) != ident.get(key):
                rec[key] = ident[key]
                changed = True
        if not rec.get("seen"):
            rec["seen"] = True
            changed = True
        rec["last_seen"] = now
        if changed:
            self.boxes_rev += 1
        return rec

    # -- receiving ---------------------------------------------------------
    def datagram_received(self, data, addr):
        """Kept for the tests; the live path calls _handle from its own thread."""
        self._handle(data, addr)

    def _handle(self, data, addr):
        if addr and self.send_port is not None and addr[1] == self.send_port:
            # Our own broadcast (the spoofed RELEASE in particular) loops back
            # to this socket from our send port. Counting it as the box speaking
            # would break the "nothing heard" timeout and could adopt our own
            # ciaddr. The port is the exact tell: nothing else sends from it.
            return
        p = parse(data)
        if p is None:
            return
        if p["op"] == BOOTREPLY:
            self._reply(p)
            return
        macb = p["mac"][:6]
        mtext = mac_text(macb)
        ident = fetch_identity(macb, p.get("client_id"))
        if ident is not None:
            self._note_box(ident, addr)
            if ident["mac"] != mtext and self.aliases.get(mtext) != ident["mac"]:
                self.aliases[mtext] = ident["mac"]
                self._queue("dhcp_identity", mac=mtext, label=ident["label"],
                            note="%s is speaking DHCP from %s but names %s - same box"
                                 % (ident["label"], mtext, ident["mac"]))
        if not self._accepts(macb, ident):
            self.others += 1
            # Keep a few full samples of anything else that speaks DHCP on this
            # LAN: the M616T sends from a second (WiFi) MAC on some boots, and a
            # Fetch box that is not the chosen target still tells us what it is.
            seen_mac = self.other_samples.get(mtext, 0)
            label = ident["label"] if ident else ""
            if seen_mac < 3:
                self.other_samples[mtext] = seen_mac + 1
                self._queue("dhcp_other", mac=mtext, client=addr[0],
                            type=TYPE_NAME.get(p["msgtype"], "?"),
                            mtype=p["msgtype"], xid=p["xid"],
                            ciaddr=p["ciaddr"], yiaddr=p["yiaddr"], label=label,
                            opts=sorted(p["opts"].keys())[:16],
                            head_hex=data[:80].hex(),
                            opts_hex=data[240:320].hex(), sample=True)
            elif self.others % 25 == 1:
                self._queue("dhcp_other", mac=mtext, client=addr[0], label=label,
                            type=TYPE_NAME.get(p["msgtype"], "?"),
                            mtype=p["msgtype"], sample=False)
            return
        self.seen += 1
        self._learn(p, macb, mtext)
        mtype = p["msgtype"]
        if mtype == DISCOVER:
            self._discover(p, addr)
        elif mtype == REQUEST:
            self._request(p, addr)
        elif mtype == INFORM:
            self._inform(p, addr)
        elif mtype == DECLINE:
            self._set(self.state, "the box DECLINEd %s - something else on the LAN "
                                  "is using it" % p["requested"])
            self._queue("dhcp_decline", mac=mtext, client=addr[0],
                        requested=p["requested"])
        elif mtype == RELEASE:
            self._queue("dhcp_box_release", mac=mtext, client=addr[0],
                        ciaddr=p["ciaddr"])
        else:
            self._queue("dhcp", type=TYPE_NAME.get(mtype, str(mtype)), mac=mtext,
                        client=addr[0], xid=p["xid"])

    def _box_at(self, client_ip):
        """The known Fetch box whose MAC owns `client_ip`, if any."""
        try:
            mac = _arp_table().get(client_ip)
        except Exception:                      # noqa: BLE001 - never break a query
            mac = None
        if not mac:
            return None
        if mac in self.boxes:
            return mac
        if self.mac_text and mac == self.mac_text:
            return mac
        return None

    def _learn(self, p, macb, mtext):
        """Remember the box's own identity for the packets we forge for it.

        The M616T sends option 61 as a type-0 string, "M616T-0c:56:5c:aa:bb:cc",
        not the usual 01+hardware address. A server that keys leases by
        client-id (dnsmasq does) will ignore a DHCPRELEASE that carries a
        different one, so the forged release has to quote the box's own.
        """
        cid = p.get("client_id")
        if self.mac is not None and self._primary(mtext):
            if cid and cid != self.client_id and cid != self.learned_client_id:
                self.learned_client_id = cid
                self.client_id = cid
                self._queue("dhcp_client_id", client=mtext,
                            client_id=cid[:32].decode("latin-1"),
                            note="the box identifies itself as %r; releases will quote it"
                                 % cid[:32].decode("latin-1"))
            if p["ciaddr"] and p["ciaddr"] != "0.0.0.0":
                self.box_ip = p["ciaddr"]
            elif p["requested"] and p["requested"] != "0.0.0.0":
                self.box_ip = p["requested"]

    def _reply(self, p):
        """BOOTREPLYs are other servers (or the box's own). Only NAKs matter."""
        if p["msgtype"] != NAK or p["mac"][:6] != self.mac[:6]:
            return
        self.naks += 1
        self._queue("dhcp_nak", server=p["server_id"], mac=mac_text(p["mac"]),
                    note="the router refused the box's address - expect a DISCOVER")
        if self.state in (IDLE, RELEASED):
            self._set(self.state, "the router NAKed the box; waiting for its DISCOVER")

    def _discover(self, p, addr):
        macb = p["mac"][:6]
        mtext = mac_text(macb)
        self.discoveries += 1
        t0 = time.monotonic()
        primary = self._primary(mtext)
        if primary:
            self.last_discover = t0
        before = self.unpacked(p, mtext)
        self._offer(macb, p["xid"], before)
        if self.preack:
            # An ACK before the REQUEST is ignored by a conforming client and
            # latched by a sloppy one. It costs one packet and can save a round
            # trip that the router would otherwise win.
            self._ack(macb, p["xid"], before)
        self.reply_ms = round((time.monotonic() - t0) * 1000, 2)
        if primary and self.state not in (WON, OK):
            self._set(OFFERING, "offered %s to %s" % (before, mtext))
        # Two more copies, because a bridge, a busy client or a lost broadcast
        # costs us the race for a whole boot cycle otherwise.
        if self.loop is not None:
            try:
                self.loop.call_soon_threadsafe(self._schedule_retries, macb,
                                              p["xid"], p["requested"])
            except RuntimeError:
                pass
        self._queue("dhcp_offer", mac=mtext, client=addr[0], offer=before,
                    xid=p["xid"], preack=self.preack, asked=p["requested"],
                    ms=self.reply_ms)

    def _schedule_retries(self, macb, xid, requested):
        self.timers = [self.loop.call_later(delay, self._offer, macb, xid,
                                            self.unpacked({"requested": requested},
                                                          mac_text(macb)))
                       for delay in (0.008, 0.045)]

    def unpacked(self, p, mtext=None):
        """Which address to offer: its own, if that is genuinely on our subnet."""
        mtext = mtext or (mac_text(p["mac"]) if p.get("mac") else self.mac_text)
        req = p.get("requested")
        if req and req != "0.0.0.0":
            if same_subnet(self.server_ip, req, self.mask):
                return self._addr_for(mtext, req)
            if self.ignored_requested != req:
                self.ignored_requested = req
                self._queue("dhcp_ignored_requested", requested=req, mac=mtext,
                            note="the box asked for %s, outside %s/%s - offering %s"
                                 % (req, self.server_ip, self.mask,
                                    self._addr_for(mtext)))
        return self._addr_for(mtext)

    def _request(self, p, addr):
        macb = p["mac"][:6]
        mtext = mac_text(macb)
        primary = self._primary(mtext)
        sid = p["server_id"]
        if sid and sid != self.server_ip:
            if primary:
                self._lose(sid, addr[0], p["xid"], macb=macb)
            else:
                self._queue("dhcp_other_lost", mac=mtext, server=sid,
                            note="%s took %s's offer, not ours" % (mtext, sid))
            return
        want = p["requested"] or p["ciaddr"]
        if want and want != "0.0.0.0" and not same_subnet(self.server_ip, want, self.mask):
            # A different subnet means the box is somewhere else now; NAK so it
            # starts over instead of keeping an address it cannot reach us on.
            self._nak(macb, p["xid"])
            self._queue("dhcp_nak_sent", mac=mtext, client=addr[0], requested=want)
            return
        ip = want if want and want != "0.0.0.0" else self._addr_for(mtext)
        self.addr_for[mtext] = ip
        self._ack(macb, p["xid"], ip)
        rec = self.boxes.get(self._who(mtext))
        if rec is not None:
            if rec.get("ip") != ip or not rec.get("acks"):
                rec["ip"] = ip
                rec["acks"] = (rec.get("acks") or 0) + 1
                rec["seen"] = True
                self.boxes_rev += 1
            else:
                rec["acks"] += 1
        if not primary:
            self._queue("dhcp_ack_other", mac=mtext, client=addr[0], lease=ip,
                        note="%s accepted %s" % (mtext, ip))
            return
        if mtext == self.mac_text or self.mac is None:
            self.offer_ip = ip
        self.client_ip = ip
        self._set(WON, "%s accepted %s; it is using this installer for DNS"
                  % (mtext, ip))
        self._queue("dhcp_ack", mac=mtext, client=addr[0], lease=ip,
                    requested=want, server_id=sid, xid=p["xid"])

    def _inform(self, p, addr):
        """INFORM keeps the box's address, so it only wants options.

        This is the cheapest way to steer a box that already has a valid lease
        without winning any race: answer its INFORM with DNS pointed at us.
        """
        macb = p["mac"][:6]
        mtext = mac_text(macb)
        ip = p["ciaddr"] if p["ciaddr"] != "0.0.0.0" else self._addr_for(mtext)
        self.addr_for[mtext] = ip
        self._ack(macb, p["xid"], "0.0.0.0", msgtype=ACK)
        rec = self.boxes.get(self._who(mtext))
        if rec is not None and rec.get("ip") != ip:
            rec["ip"] = ip
            self.boxes_rev += 1
        if self._primary(mtext):
            self.client_ip = ip
            if mtext == self.mac_text or self.mac is None:
                self.offer_ip = ip
            self._set(OK, "answered %s's INFORM: it keeps %s and takes DNS from "
                          "this installer" % (mtext, ip))
        self._queue("dhcp_inform", mac=mtext, client=addr[0], ciaddr=p["ciaddr"])

    # -- outcome -----------------------------------------------------------
    def _lose(self, sid, client, xid=None, macb=None):
        """Somebody else's server id in the REQUEST: the box went with them.

        The race is over for this boot, but the window stays open: a fresh
        DISCOVER (the operator power-cycling the box) clears the loss and races
        again, and the RELEASE keeps being re-spoofed so that next boot starts
        from nothing rather than from the router's cached lease.
        """
        self.losses += 1
        self.lost_to = sid
        nudged = False
        if self.nak_retry and xid is not None and self.nak_retries < self.nak_cap:
            # Sent before the log, like every other reply: the box is sitting in
            # REQUESTING waiting for the router's ACK, and whoever gets there
            # first decides whether this boot is over.
            self.nak_retries += 1
            self._nak(macb or self.mac, xid)
            nudged = True
        ms = None
        if self.last_discover:
            ms = int(round((time.monotonic() - self.last_discover) * 1000))
        if self.loop is not None:
            self.deadline = max(self.deadline, self.loop.time() + self.seconds)
        self._set(LOST, "%s (%s answered first%s)"
                  % (LOST_TEXT, sid, "" if ms is None else ", %d ms after the DISCOVER" % ms))
        self._queue("dhcp_lost", server=sid, client=client, ms=ms,
                    note=LOST_TEXT, state=self.state, losses=self.losses,
                    nak_retry=nudged)
        if nudged:
            self._queue("dhcp_nak_retry", server=sid, xid=xid,
                        note="NAKed the box's REQUEST to %s so it starts over" % sid,
                        tries=self.nak_retries)

    def note_dns(self, client_ip):
        """A DNS query arrived: proof, but only if it is from our lease.

        Another host on the LAN that happens to use this installer as its DNS -
        a box from an earlier run, or the installer PC itself - says nothing
        about the MAC being raced for. Counting it would report success while
        the real box was still on the router's lease.

        A query from our own leased address overrides a lost race: on the gen3
        box a race was called lost and the box then configured itself from our
        speculative ACK anyway, so the loss was early, not wrong to report.
        """
        if not client_ip or client_ip == self.server_ip:
            return
        known = {self.offer_ip, self.client_ip} | set(self.addr_for.values())
        if client_ip not in known:
            # Not an address we leased. It may still be our box: it kept the
            # router's address (the lease was lost) and took our DNS option
            # anyway, which is what a hybroad client does when it merges the
            # ACKs it saw. Ask the neighbour table whose MAC that address is.
            box = self._box_at(client_ip)
            if box is None:
                if self.other_dns != client_ip:
                    self.other_dns = client_ip
                    self._queue("dhcp_dns_other", client=client_ip,
                                mac=self.mac_text,
                                note="DNS from %s does not match %s - not counted"
                                     % (client_ip, self.mac_text or "this race"))
                return
            rec = self.boxes.get(box)
            if rec is not None and rec.get("ip") != client_ip:
                rec["ip"] = client_ip
                self.boxes_rev += 1
            self.client_ip = client_ip
            note = ("DNS from %s (%s) - it kept the router's address but is using this "
                    "installer for DNS" % (client_ip, box))
            if self.state in (LOST, TIMEOUT):
                self._set(OK, note + "; the lease was lost, the install can still proceed")
                self._queue("dhcp_recovered", client=client_ip, mac=box,
                            note=note + " after a lost lease race")
            else:
                self._set(OK, note)
                self._queue("dhcp_dns_seen", client=client_ip, mac=box, note=note)
            return
        if self.state in (LOST, TIMEOUT):
            self.client_ip = client_ip
            self._set(OK, "DNS query from %s after the race was called lost - the box "
                          "took our lease anyway" % client_ip)
            self._queue("dhcp_recovered", client=client_ip, mac=self.mac_text,
                        note="DNS from %s after a loss: the box is using this installer"
                             % client_ip)
            return
        if self.state == OK and self.client_ip == client_ip:
            return                          # already proven: one line, not one per query
        self.client_ip = client_ip
        self._set(OK, "DNS query from %s - the box is using this installer"
                  % client_ip)
        self._queue("dhcp_dns_seen", client=client_ip)

    def _set(self, state, note):
        self.state = state
        self.note = note

    def status(self):
        left = 0
        if self.loop is not None and self.deadline:
            left = max(0, int(round(self.deadline - self.loop.time())))
        return {
            "state": self.state,
            "note": self.note,
            "mac": self.mac_text,
            "any_fetch": self.any_fetch,
            "server_ip": self.server_ip,
            "gateway": self.gateway,
            "offer_ip": self.offer_ip,
            "mask": self.mask,
            "pool": list(self.pool[:6]),
            "lease": self.lease,
            "seconds_left": left,
            "sent": self.sent,
            "seen": self.seen,
            "discoveries": self.discoveries,
            "others": self.others,
            "naks": self.naks,
            "losses": self.losses,
            "nak_retries": self.nak_retries,
            "lost_to": self.lost_to,
            "client_ip": self.client_ip,
            "ignored_requested": self.ignored_requested,
            "other_macs": dict(self.other_samples),
            "other_dns": self.other_dns,
            "reply_ms": self.reply_ms,
            "boxes": [dict(b) for b in self.boxes.values()],
            "candidates": [dict(c) for c in self.candidates.values()],
            "boxes_rev": self.boxes_rev,
            "addrs": dict(self.addr_for),
        }


def _sane_mask(mask, events=None):
    """Refuse a mask so wide it cannot be a LAN.

    A /0 or /4 makes every address look local, so a box asking for a stale
    address on another subnet would be handed it and then be unreachable. If
    route detection ever produces something absurd, /24 is the safe answer.
    """
    mask = mask or "255.255.255.0"
    try:
        net = ipaddress.IPv4Network("0.0.0.0/%s" % mask, strict=False)
    except ValueError:
        return "255.255.255.0"
    if net.prefixlen < 8 or net.prefixlen > 30:
        if events is not None:
            events.log("dhcp_mask_ignored", given=str(mask), using="255.255.255.0",
                       note="a prefix outside /8../30 cannot be a LAN mask")
        return "255.255.255.0"
    return str(net.netmask)
