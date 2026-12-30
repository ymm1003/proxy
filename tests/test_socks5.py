"""Integration tests for the SOCKS5 proxy and its management API."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from socks5.app import ProxyApp
from socks5.config import Config
from socks5.protocol import (
    ATYP_DOMAIN,
    ATYP_IPV4,
    CMD_CONNECT,
    CMD_UDP_ASSOCIATE,
    METHOD_NO_AUTH,
    METHOD_USERPASS,
    SOCKS_VERSION,
    decode_udp_header,
    encode_udp_header,
)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def build_request(cmd: int, host: str, port: int, force_domain: bool = False) -> bytes:
    try:
        ip = socket.inet_aton(host)
        if not force_domain:
            return bytes([SOCKS_VERSION, cmd, 0, ATYP_IPV4]) + ip + struct.pack("!H", port)
    except OSError:
        pass
    raw = host.encode("idna")
    return bytes([SOCKS_VERSION, cmd, 0, ATYP_DOMAIN, len(raw)]) + raw + struct.pack("!H", port)


async def parse_reply(reader: asyncio.StreamReader) -> tuple[int, str, int]:
    head = await reader.readexactly(4)
    ver, rep, rsv, atyp = head
    assert ver == SOCKS_VERSION and rsv == 0
    if atyp == ATYP_IPV4:
        host = socket.inet_ntoa(await reader.readexactly(4))
    else:
        length = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(length)).decode()
    port = struct.unpack("!H", await reader.readexactly(2))[0]
    return rep, host, port


async def negotiate(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, methods: list[int]):
    writer.write(bytes([SOCKS_VERSION, len(methods)]) + bytes(methods))
    await writer.drain()
    ver, method = await reader.readexactly(2)
    assert ver == SOCKS_VERSION
    return method


class EchoTcpProtocol(asyncio.Protocol):
    def connection_made(self, transport) -> None:
        self.transport = transport

    def data_received(self, data: bytes) -> None:
        self.transport.write(data)


class EchoUdpProtocol(asyncio.DatagramProtocol):
    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        self.transport.sendto(data, addr)


class QueueUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self):
        self.queue: asyncio.Queue = asyncio.Queue()

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        self.queue.put_nowait((data, addr))


class Socks5Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmp.name) / "config.json"
        self.echo_tcp = await asyncio.get_running_loop().create_server(
            EchoTcpProtocol, "127.0.0.1", 0
        )
        self.echo_tcp_port = self.echo_tcp.sockets[0].getsockname()[1]
        self.echo_udp = None
        self.echo_udp_port = None
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            EchoUdpProtocol, local_addr=("127.0.0.1", 0)
        )
        self.echo_udp = transport
        self.echo_udp_port = transport.get_extra_info("sockname")[1]

    async def asyncTearDown(self):
        if hasattr(self, "app"):
            await self.app.shutdown()
        self.echo_tcp.close()
        await self.echo_tcp.wait_closed()
        if self.echo_udp:
            self.echo_udp.close()
        self.tmp.cleanup()

    async def start_app(self, **overrides) -> ProxyApp:
        cfg = Config(
            listen_host="127.0.0.1",
            listen_port=free_port(),
            ui_host="127.0.0.1",
            ui_port=free_port(),
            **overrides,
        )
        self.app = ProxyApp(self.config_path, cfg)
        await self.app.start_proxy()
        return self.app

    async def test_connect_no_auth(self):
        app = await self.start_app()
        port = app.server.bound_address[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            self.assertEqual(await negotiate(reader, writer, [METHOD_NO_AUTH]), METHOD_NO_AUTH)
            writer.write(build_request(CMD_CONNECT, "127.0.0.1", self.echo_tcp_port))
            await writer.drain()
            rep, _, _ = await parse_reply(reader)
            self.assertEqual(rep, 0)
            writer.write(b"hello socks5")
            await writer.drain()
            self.assertEqual(await reader.readexactly(12), b"hello socks5")
        finally:
            writer.close()

    async def test_connect_domain_resolution(self):
        app = await self.start_app()
        port = app.server.bound_address[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await negotiate(reader, writer, [METHOD_NO_AUTH])
            writer.write(build_request(CMD_CONNECT, "localhost", self.echo_tcp_port, force_domain=True))
            await writer.drain()
            rep, _, _ = await parse_reply(reader)
            self.assertEqual(rep, 0)
        finally:
            writer.close()

    async def test_auth(self):
        app = await self.start_app(auth_enabled=True, username="alice", password="s3cret")
        port = app.server.bound_address[1]

        # Wrong password
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            self.assertEqual(await negotiate(reader, writer, [METHOD_USERPASS]), METHOD_USERPASS)
            writer.write(bytes([0x01, 5]) + b"alice" + bytes([6]) + b"wrong!")
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), bytes([0x01, 0x01]))
        finally:
            writer.close()

        # No compatible method
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            self.assertEqual(await negotiate(reader, writer, [METHOD_NO_AUTH]), 0xFF)
        finally:
            writer.close()

        # Correct password
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            self.assertEqual(await negotiate(reader, writer, [METHOD_USERPASS]), METHOD_USERPASS)
            writer.write(bytes([0x01, 5]) + b"alice" + bytes([6]) + b"s3cret")
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), bytes([0x01, 0x00]))
            writer.write(build_request(CMD_CONNECT, "127.0.0.1", self.echo_tcp_port))
            await writer.drain()
            rep, _, _ = await parse_reply(reader)
            self.assertEqual(rep, 0)
        finally:
            writer.close()

    async def test_acl(self):
        app = await self.start_app(acl_mode="allow", acl_rules=["127.0.0.1"])
        port = app.server.bound_address[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await negotiate(reader, writer, [METHOD_NO_AUTH])
            writer.write(build_request(CMD_CONNECT, "127.0.0.1", self.echo_tcp_port))
            await writer.drain()
            self.assertEqual((await parse_reply(reader))[0], 0)
        finally:
            writer.close()

        await app.apply_config(
            Config.from_dict(
                {"acl_mode": "deny", "acl_rules": ["127.0.0.1"]}, base=app.config
            )
        )
        port = app.server.bound_address[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await negotiate(reader, writer, [METHOD_NO_AUTH])
            writer.write(build_request(CMD_CONNECT, "127.0.0.1", self.echo_tcp_port))
            await writer.drain()
            self.assertEqual((await parse_reply(reader))[0], 0x02)
        finally:
            writer.close()

    async def test_udp_associate(self):
        app = await self.start_app()
        port = app.server.bound_address[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await negotiate(reader, writer, [METHOD_NO_AUTH])
            writer.write(build_request(CMD_UDP_ASSOCIATE, "0.0.0.0", 0))
            await writer.drain()
            rep, bind_host, bind_port = await parse_reply(reader)
            self.assertEqual(rep, 0)
            self.assertGreater(bind_port, 0)

            loop = asyncio.get_running_loop()
            udp_transport, udp_protocol = await loop.create_datagram_endpoint(
                QueueUdpProtocol, remote_addr=(bind_host, bind_port)
            )
            try:
                packet = encode_udp_header("localhost", self.echo_udp_port, b"udp-ping")
                udp_transport.sendto(packet)
                data, _ = await asyncio.wait_for(udp_protocol.queue.get(), 5)
                parsed = decode_udp_header(data)
                self.assertIsNotNone(parsed)
                _, frag, src_host, src_port, payload = parsed
                self.assertEqual(frag, 0)
                self.assertEqual(payload, b"udp-ping")
                self.assertEqual((src_host, src_port), ("127.0.0.1", self.echo_udp_port))
            finally:
                udp_transport.close()
        finally:
            writer.close()

    async def test_bind(self):
        app = await self.start_app()
        port = app.server.bound_address[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await negotiate(reader, writer, [METHOD_NO_AUTH])
            writer.write(build_request(0x02, "127.0.0.1", 0))
            await writer.drain()
            rep, bind_host, bind_port = await parse_reply(reader)
            self.assertEqual(rep, 0)
            self.assertGreater(bind_port, 0)
            peer_reader, peer_writer = await asyncio.open_connection(bind_host, bind_port)
            try:
                rep2, _, _ = await parse_reply(reader)
                self.assertEqual(rep2, 0)
                peer_writer.write(b"bind-ok")
                await peer_writer.drain()
                self.assertEqual(await reader.readexactly(7), b"bind-ok")
            finally:
                peer_writer.close()
        finally:
            writer.close()

    async def test_udp_fragmentation(self):
        app = await self.start_app()
        port = app.server.bound_address[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await negotiate(reader, writer, [METHOD_NO_AUTH])
            writer.write(build_request(CMD_UDP_ASSOCIATE, "0.0.0.0", 0))
            await writer.drain()
            rep, _, bind_port = await parse_reply(reader)
            self.assertEqual(rep, 0)
            loop = asyncio.get_running_loop()
            udp_transport, udp_protocol = await loop.create_datagram_endpoint(
                QueueUdpProtocol, remote_addr=("127.0.0.1", bind_port)
            )
            try:
                udp_transport.sendto(encode_udp_header("127.0.0.1", self.echo_udp_port, b"hel", frag=0x01))
                udp_transport.sendto(encode_udp_header("127.0.0.1", self.echo_udp_port, b"lo", frag=0x81))
                data, _ = await asyncio.wait_for(udp_protocol.queue.get(), 5)
                self.assertEqual(decode_udp_header(data)[4], b"hello")
            finally:
                udp_transport.close()
        finally:
            writer.close()

    async def test_unsupported_command(self):
        app = await self.start_app()
        port = app.server.bound_address[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await negotiate(reader, writer, [METHOD_NO_AUTH])
            writer.write(bytes([SOCKS_VERSION, 0x09, 0, ATYP_IPV4]) + socket.inet_aton("127.0.0.1") + struct.pack("!H", 80))
            await writer.drain()
            self.assertEqual((await parse_reply(reader))[0], 0x07)
        finally:
            writer.close()

    async def test_web_api(self):
        app = await self.start_app()
        ui_addr = await app.webui.start()
        base = f"http://{ui_addr[0]}:{ui_addr[1]}"

        def get(path: str) -> tuple[int, bytes]:
            with urllib.request.urlopen(base + path, timeout=5) as resp:
                return resp.status, resp.read()

        def post(path: str, data: dict | None = None) -> dict:
            req = urllib.request.Request(
                base + path,
                data=json.dumps(data or {}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read())

        status, html = await asyncio.to_thread(get, "/")
        self.assertEqual(status, 200)
        self.assertIn(b"SOCKS5", html)
        status, body = await asyncio.to_thread(get, "/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["state"], "running")
        status, body = await asyncio.to_thread(get, "/api/config")
        self.assertEqual(json.loads(body)["listen_port"], app.config.listen_port)
        await asyncio.to_thread(post, "/api/stop")
        self.assertEqual(app.manager.state, "stopped")
        await asyncio.to_thread(post, "/api/start")
        self.assertEqual(app.manager.state, "running")

    async def test_web_ui_port_rebind(self):
        app = await self.start_app()
        old_addr = await app.webui.start()
        old_port = old_addr[1]
        new_port = free_port()
        body = {**app.config.to_dict(mask_password=False), "ui_port": new_port}

        def put_config() -> dict:
            req = urllib.request.Request(
                f"http://127.0.0.1:{old_port}/api/config",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PUT",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read())

        result = await asyncio.to_thread(put_config)
        self.assertEqual(result["ui_port"], new_port)
        self.assertEqual(result["ui_addr"], ["127.0.0.1", new_port])
        self.assertEqual(json.loads(self.config_path.read_text(encoding="utf-8"))["ui_port"], new_port)

        def get_status(port: int) -> dict:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5) as resp:
                return json.loads(resp.read())

        self.assertEqual((await asyncio.to_thread(get_status, new_port))["state"], "running")
        with self.assertRaises(OSError):
            await asyncio.to_thread(get_status, old_port)

        # Proxy remains functional after the console has moved.
        port = app.server.bound_address[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await negotiate(reader, writer, [METHOD_NO_AUTH])
            writer.write(build_request(CMD_CONNECT, "127.0.0.1", self.echo_tcp_port))
            await writer.drain()
            self.assertEqual((await parse_reply(reader))[0], 0)
        finally:
            writer.close()

    async def test_web_ui_port_rebind_conflict(self):
        app = await self.start_app()
        ui_addr = await app.webui.start()
        app.config.save(self.config_path)
        blocker = await asyncio.get_running_loop().create_server(
            EchoTcpProtocol, "127.0.0.1", 0
        )
        busy_port = blocker.sockets[0].getsockname()[1]
        body = {**app.config.to_dict(mask_password=False), "ui_port": busy_port}
        try:
            def put_config() -> None:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{ui_addr[1]}/api/config",
                    data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="PUT",
                )
                urllib.request.urlopen(req, timeout=5)

            with self.assertRaises(urllib.error.HTTPError) as ctx:
                await asyncio.to_thread(put_config)
            self.assertEqual(ctx.exception.code, 400)
            self.assertEqual(app.config.ui_port, ui_addr[1])
            self.assertEqual(
                json.loads(self.config_path.read_text(encoding="utf-8"))["ui_port"], ui_addr[1]
            )
            def get_status() -> int:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{ui_addr[1]}/api/status", timeout=5
                ) as resp:
                    return resp.status

            self.assertEqual(await asyncio.to_thread(get_status), 200)
        finally:
            blocker.close()
            await blocker.wait_closed()


if __name__ == "__main__":
    unittest.main()
