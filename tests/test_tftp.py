"""TFTP receive: the only way BusyBox 1.21 can push a file to us."""
import asyncio
import os
import socket
import struct
import tempfile
import unittest

from hdfi.tftp import TftpServer


class TftpTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dir = tempfile.mkdtemp()
        self.done = {}
        self.server = await TftpServer(
            "127.0.0.1", 16970, self.dir,
            lambda p, n, w: self.done.update(path=p, name=n, why=w)).start()
        self.loop = asyncio.get_running_loop()

    async def asyncTearDown(self):
        self.server.stop()

    async def _put(self, name, payload):
        cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cli.setblocking(False)
        try:
            await self.loop.sock_sendto(
                cli, struct.pack("!H", 2) + name.encode() + b"\x00octet\x00",
                ("127.0.0.1", 16970))
            ack, addr = await asyncio.wait_for(self.loop.sock_recvfrom(cli, 2048), 3)
            self.assertEqual(struct.unpack("!HH", ack[:4]), (4, 0))
            for off in range(0, max(len(payload), 1), 512):
                block = payload[off:off + 512]
                n = off // 512 + 1
                await self.loop.sock_sendto(
                    cli, struct.pack("!HH", 3, n) + block, addr)
                a, _ = await asyncio.wait_for(self.loop.sock_recvfrom(cli, 2048), 3)
                self.assertEqual(struct.unpack("!HH", a[:4]), (4, n))
            await asyncio.sleep(0.2)
        finally:
            cli.close()

    async def test_multiblock_upload(self):
        payload = bytes(range(256)) * 5          # 1280 bytes = 512+512+256
        await self._put("play.bin", payload)
        self.assertEqual(self.done.get("name"), "play.bin")
        with open(self.done["path"], "rb") as fh:
            self.assertEqual(fh.read(), payload)

    async def test_empty_file_still_completes(self):
        await self._put("empty.bin", b"")
        self.assertIn("path", self.done)
        self.assertEqual(os.path.getsize(self.done["path"]), 0)

    async def test_path_traversal_is_stripped(self):
        await self._put("../../evil.bin", b"x" * 10)
        self.assertEqual(os.path.dirname(self.done["path"]), self.dir)
