"""Minimal TFTP write-request receiver.

The box has BusyBox 1.21: no `nc`, no `wget --post-file`, but `tftp -p` exists,
so TFTP is the only way to get a file *off* the device. This accepts WRQs, saves
each file under a directory, and reports when one completes.

    tftp = TftpServer("0.0.0.0", 69, outdir, on_done)
    await tftp.start()

Protocol: client sends WRQ to the well-known port, the server answers ACK 0 from
a fresh socket for that transfer, then ACKs each DATA block. A block shorter
than the block size ends the transfer. Errors and timeouts drop the transfer
without leaving a partial file behind.
"""
import asyncio
import os
import struct
import time

OP_RRQ, OP_WRQ, OP_DATA, OP_ACK, OP_ERROR = 1, 2, 3, 4, 5
BLOCK = 512


def _parse_request(data):
    if len(data) < 4:
        return None, None, None
    opcode = struct.unpack("!H", data[:2])[0]
    body = data[2:]
    parts = body.split(b"\x00")
    if len(parts) < 2:
        return opcode, None, None
    return opcode, parts[0].decode("latin-1"), parts[1].decode("latin-1")


class _Transfer(asyncio.DatagramProtocol):
    """One file, one socket, ACK per block."""

    def __init__(self, server, name, addr):
        self.server = server
        self.name = name
        self.peer = addr
        self.expected = 1
        self.buf = bytearray()
        self.done = False
        self.transport = None
        self.started = time.monotonic()

    def connection_made(self, transport):
        self.transport = transport
        # ACK block 0 opens the transfer, per RFC 1350.
        transport.sendto(struct.pack("!HH", OP_ACK, 0), self.peer)

    def datagram_received(self, data, addr):
        if addr != self.peer or self.done:
            return
        if len(data) < 4:
            return
        opcode, block = struct.unpack("!HH", data[:4])
        if opcode == OP_ERROR:
            self._finish(False, "peer sent ERROR")
            return
        if opcode != OP_DATA:
            return
        tr = self.transport
        if tr is None:
            return
        if block == self.expected:
            self.buf += data[4:]
            tr.sendto(struct.pack("!HH", OP_ACK, block), self.peer)
            self.expected += 1
            if len(data) - 4 < BLOCK:
                self._finish(True)
        elif block == self.expected - 1:
            # Duplicate of the block we just ACKed; re-ACK rather than duplicate data.
            tr.sendto(struct.pack("!HH", OP_ACK, block), self.peer)

    def _finish(self, ok, why=""):
        if self.done:
            return
        self.done = True
        path = None
        if ok:
            # A zero-length file arrives as one DATA block of 0 bytes, so write
            # even when nothing accumulated - otherwise the transfer "succeeds"
            # and leaves no file to report.
            safe = os.path.basename(self.name).replace("\x00", "") or "upload.bin"
            path = os.path.join(self.server.outdir, safe)
            with open(path, "wb") as fh:
                fh.write(self.buf)
        if self.transport is not None:
            self.transport.close()
        self.server.transfer_done(self, path if ok else None, why)

    def timeout(self):
        if not self.done and time.monotonic() - self.started > self.server.idle_timeout:
            self._finish(False, "timeout")


class _Root(asyncio.DatagramProtocol):
    def __init__(self, server):
        self.server = server
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        opcode, name, mode = _parse_request(data)
        if opcode != OP_WRQ or not name:
            return                      # we only take uploads
        self.server.start_transfer(name, addr)


class TftpServer:
    def __init__(self, host, port, outdir, on_done=None, idle_timeout=25.0):
        self.host = host
        self.port = port
        self.outdir = outdir
        self.on_done = on_done
        self.idle_timeout = idle_timeout
        self.transfers = []
        self.tasks = []
        self.transport = None

    async def start(self):
        os.makedirs(self.outdir, exist_ok=True)
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: _Root(self), local_addr=(self.host, self.port))
        return self

    def start_transfer(self, name, addr):
        loop = asyncio.get_running_loop()
        task = loop.create_task(self._open(name, addr))
        self.tasks.append(task)
        task.add_done_callback(lambda t: self.tasks.remove(t) if t in self.tasks else None)

    async def _open(self, name, addr):
        loop = asyncio.get_running_loop()
        transport, proto = await loop.create_datagram_endpoint(
            lambda: _Transfer(self, name, addr), local_addr=(self.host, 0))
        self.transfers.append(proto)
        proto.started = time.monotonic()

    def transfer_done(self, proto, path, why):
        if proto in self.transfers:
            self.transfers.remove(proto)
        if self.on_done is not None:
            self.on_done(path, proto.name, why)

    def stop(self):
        for proto in list(self.transfers):
            if proto.transport is not None:
                proto.transport.close()
        self.transfers = []
        if self.transport is not None:
            self.transport.close()
            self.transport = None
