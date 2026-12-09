"""A very small HTTP/1.1 server: match a route, serve a file, else 404."""
import fnmatch
import os
import urllib.parse


class Route:
    """One glob -> one file, optional explicit MIME.

    MIME can be forced with GLOB=PATH::TYPE (used for .htm files that need to be
    evaluated as script, and for appcache manifests, which browsers only accept
    as text/cache-manifest).
    """

    def __init__(self, pattern, path, content_type=None, name=None):
        self.pattern = pattern
        self.path = path
        self.content_type = content_type
        self.name = name or pattern

    def matches(self, host, target):
        subject = (host or "") + (target or "")
        return fnmatch.fnmatch(subject.lower(), self.pattern.lower())


class Router:
    def __init__(self, routes):
        self.routes = list(routes)

    def resolve(self, host, target):
        for r in self.routes:
            if r.matches(host, target):
                return r
        return None


async def handle_client(reader, writer, router, events, tag, on_hit=None):
    peer = writer.get_extra_info("peername")
    sni = None
    try:
        sslsock = writer.get_extra_info("ssl_object")
        if sslsock is not None:
            sni = getattr(sslsock, "hdfi_sni", None) or sslsock.server_hostname
    except Exception:      # noqa: BLE001
        pass
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except Exception:      # noqa: BLE001 - client hung up or spoke nonsense
        writer.close()
        return
    lines = head.decode("latin-1").split("\r\n")
    request = lines[0] if lines else ""
    method, target = "", ""
    if len(request.split(" ")) >= 2:
        method, target = request.split(" ")[0], request.split(" ")[1]
    host = ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
    host = headers.get("host", "")
    route = router.resolve(host, target)
    accept = headers.get("accept", "")
    kind = "xhr" if (headers.get("x-requested-with")
                     or "json" in accept
                     or "javascript" in accept
                     or not accept.startswith("text/html")) else "doc"
    events.log("http", channel=tag, peer=peer[0] if peer else None, sni=sni,
               host=host, method=method, target=target, served=bool(route),
               route=route.name if route else None,
               request_kind=kind, accept=accept, ua=headers.get("user-agent", ""),
               referer=headers.get("referer", ""))
    if route is not None and on_hit is not None:
        on_hit(route, target)
    if route is None:
        body = b"not found\n"
        writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: "
                     + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
    else:
        with open(route.path, "rb") as fh:
            body = fh.read()
        ctype = route.content_type
        ext = os.path.splitext(route.path)[1].lower()
        if ctype is None:
            if ext in (".appcache", ".manifest"):
                ctype = "text/cache-manifest"
            elif ext in (".html", ".htm"):
                ctype = "text/html"
            elif ext == ".json":
                ctype = "application/json"
            else:
                ctype = "application/javascript"
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: " + ctype.encode()
                     + b"\r\nContent-Length: " + str(len(body)).encode()
                     + b"\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n")
        # Stream the body: a 3.4 MB write() handed whole to asyncio can race a
        # close on a slow client, and the client then hashes a short file.
        CHUNK = 65536
        for off in range(0, len(body), CHUNK):
            writer.write(body[off:off + CHUNK])
            try:
                await writer.drain()
            except Exception:      # noqa: BLE001 - client hung up mid-body
                break
        events.log("send", channel=tag, route=route.name, bytes=len(body))
    try:
        await writer.drain()
    except Exception:      # noqa: BLE001
        pass
    writer.close()
