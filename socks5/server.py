"""Async SOCKS5 server: CONNECT, BIND, UDP ASSOCIATE, auth and ACL."""

from __future__ import annotations

import asyncio
import socket
import time

from .config import Config
from .manager import ProxyManager, SessionInfo, check_acl
from .protocol import (
    AUTH_VERSION,
    CMD_BIND,
    CMD_CONNECT,
    CMD_UDP_ASSOCIATE,
    MAX_UDP_PAYLOAD,
    METHOD_NO_AUTH,
    METHOD_NO_ACCEPTABLE,
    METHOD_USERPASS,
    REP_COMMAND_NOT_SUPPORTED,
    REP_CONNECTION_REFUSED,
    REP_GENERAL_FAILURE,
    REP_HOST_UNREACHABLE,
    REP_NOT_ALLOWED,
    REP_SUCCEEDED,
    REP_TTL_EXPIRED,
    REPLY_NAMES,
    SOCKS_VERSION,
    decode_udp_header,
    encode_reply,
    encode_udp_header,
    read_auth,
    read_greeting,
    read_request,
)

HANDSHAKE_TIMEOUT = 15
CONNECT_TIMEOUT = 10
BIND_TIMEOUT = 60


class _UdpClientRelay(asyncio.DatagramProtocol):
    """Client-facing UDP endpoint allocated by UDP ASSOCIATE."""

    def __init__(self, server: "Socks5Server", client_addr: tuple, session: SessionInfo):
        self.server = server
        self.client_addr = client_addr
        self.udp_addr: tuple | None = None
        self.session = session
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        # RFC 1928: the UDP relay only accepts datagrams from the TCP client's IP.
        if addr[0] != self.client_addr[0]:
            self.server.manager.log("WARNING", f"拒绝来自非授权 UDP 源 {addr[0]} 的数据包")
            return
        self.udp_addr = addr
        self.server.on_udp_datagram(data, addr, self)

    def error_received(self, exc: Exception) -> None:
        self.server.manager.log("WARNING", f"UDP 中继错误: {exc}")


class _UdpRemoteProtocol(asyncio.DatagramProtocol):
    """Per-target UDP endpoint that relays replies back to the client."""

    def __init__(self, relay: _UdpClientRelay, server: "Socks5Server", key: tuple):
        self.relay = relay
        self.server = server
        self.key = key

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        entry = self.server.udp_remotes.get(self.key)
        if entry is not None:
            entry[1] = time.monotonic()
        relay = self.relay
        target = relay.udp_addr or relay.client_addr
        if relay.transport is None or relay.transport.is_closing():
            return
        try:
            packet = encode_udp_header(addr[0], addr[1], data)
            relay.transport.sendto(packet, target)
        except (ValueError, OSError) as exc:
            self.server.manager.log("WARNING", f"UDP 回包失败: {exc}")
            return
        self.server.manager.record_udp_packet()
        self.server.manager.record_bytes(down=len(data), session=relay.session)

    def error_received(self, exc: Exception) -> None:
        self.server.manager.log("DEBUG", f"UDP 远端错误: {exc}")


class Socks5Server:
    def __init__(self, config: Config, manager: ProxyManager):
        self.config = config
        self.manager = manager
        self._server: asyncio.AbstractServer | None = None
        self._sem: asyncio.Semaphore | None = None
        self._active_tasks: set[asyncio.Task] = set()
        self.udp_remotes: dict[tuple, list] = {}
        self._fragments: dict[tuple, tuple[bytes, bytearray, float]] = {}
        self._bg_tasks: set[asyncio.Task] = set()

    @property
    def bound_address(self) -> tuple[str, int] | None:
        if self._server is None or not self._server.sockets:
            return None
        sockname = self._server.sockets[0].getsockname()
        return str(sockname[0]), int(sockname[1])

    async def start(self) -> tuple[str, int]:
        self._sem = asyncio.Semaphore(self.config.max_connections)
        self._server = await asyncio.start_server(
            self._on_client,
            self.config.listen_host,
            self.config.listen_port,
            reuse_address=True,
        )
        addr = self.bound_address
        assert addr is not None
        self.manager.log("INFO", f"SOCKS5 服务已启动，监听 {addr[0]}:{addr[1]}")
        return addr

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for task in list(self._active_tasks):
            task.cancel()
        if self._active_tasks:
            await asyncio.gather(*self._active_tasks, return_exceptions=True)
        self._active_tasks.clear()
        for task in list(self._bg_tasks):
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        self._bg_tasks.clear()
        self._close_udp_remotes()
        self.manager.log("INFO", "SOCKS5 服务已停止")

    def close_session(self, session_id: str) -> bool:
        task = self.manager.get_session_task(session_id)
        if task is None:
            return False
        task.cancel()
        return True

    def _close_udp_remotes(self) -> None:
        for entry in self.udp_remotes.values():
            transport = entry[0]
            if not transport.is_closing():
                transport.close()
        self.udp_remotes.clear()

    async def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        assert self._sem is not None
        peer = writer.get_extra_info("peername")
        client = f"{peer[0]}:{peer[1]}" if peer else "unknown"
        task = asyncio.current_task()
        async with self._sem:
            if task is not None:
                self._active_tasks.add(task)
            session = self.manager.register_session(client, task)
            self.manager.log("INFO", f"[{session.id}] 新连接 {client}")
            try:
                await self._handle_session(reader, writer, session)
            except (EOFError, ConnectionError, OSError, asyncio.CancelledError, ValueError):
                pass
            except Exception as exc:
                self.manager.record_error()
                self.manager.log("ERROR", f"[{session.id}] 会话异常: {exc}")
            finally:
                self.manager.unregister_session(session.id)
                self._active_tasks.discard(task)
                writer.close()
                try:
                    await writer.wait_closed()
                except (OSError, ConnectionError):
                    pass
                self.manager.log("INFO", f"[{session.id}] 连接关闭 (↑{session.bytes_up} ↓{session.bytes_down} 字节)")

    async def _handle_session(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, session: SessionInfo
    ) -> None:
        greeting = await asyncio.wait_for(read_greeting(reader), HANDSHAKE_TIMEOUT)

        if self.config.auth_enabled:
            if METHOD_USERPASS not in greeting:
                writer.write(bytes([SOCKS_VERSION, METHOD_NO_ACCEPTABLE]))
                await writer.drain()
                self.manager.log("WARNING", f"[{session.id}] 客户端不支持用户名密码认证")
                return
            writer.write(bytes([SOCKS_VERSION, METHOD_USERPASS]))
            await writer.drain()
            try:
                username, password = await asyncio.wait_for(read_auth(reader), HANDSHAKE_TIMEOUT)
            except ValueError as exc:
                self.manager.log("WARNING", f"[{session.id}] 认证报文错误: {exc}")
                writer.write(bytes([AUTH_VERSION, 0x01]))
                await writer.drain()
                return
            if username != self.config.username or password != self.config.password:
                writer.write(bytes([AUTH_VERSION, 0x01]))
                await writer.drain()
                self.manager.log("WARNING", f"[{session.id}] 认证失败: 用户 {username}")
                return
            writer.write(bytes([AUTH_VERSION, 0x00]))
            await writer.drain()
            session.user = username
        else:
            if METHOD_NO_AUTH not in greeting:
                writer.write(bytes([SOCKS_VERSION, METHOD_NO_ACCEPTABLE]))
                await writer.drain()
                self.manager.log("WARNING", f"[{session.id}] 无可用认证方法")
                return
            writer.write(bytes([SOCKS_VERSION, METHOD_NO_AUTH]))
            await writer.drain()

        cmd, host, port = await asyncio.wait_for(read_request(reader), HANDSHAKE_TIMEOUT)
        session.command = {CMD_CONNECT: "CONNECT", CMD_BIND: "BIND", CMD_UDP_ASSOCIATE: "UDP"}.get(
            cmd, f"CMD-{cmd}"
        )
        allowed, reason = check_acl(host, self.config)
        if not allowed:
            writer.write(encode_reply(REP_NOT_ALLOWED))
            await writer.drain()
            self.manager.log("WARNING", f"[{session.id}] ACL 拒绝 {host}:{port} ({reason})")
            return

        if cmd == CMD_CONNECT:
            await self._handle_connect(reader, writer, session, host, port)
        elif cmd == CMD_BIND:
            await self._handle_bind(reader, writer, session, host, port)
        elif cmd == CMD_UDP_ASSOCIATE:
            await self._handle_udp_associate(reader, writer, session)
        else:
            writer.write(encode_reply(REP_COMMAND_NOT_SUPPORTED))
            await writer.drain()
            self.manager.log("WARNING", f"[{session.id}] 不支持的命令 {cmd}")

    async def _pipe(
        self,
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter,
        session: SessionInfo,
        direction: str,
    ) -> None:
        try:
            while True:
                try:
                    data = await asyncio.wait_for(src.read(65536), timeout=self.config.idle_timeout)
                except asyncio.TimeoutError:
                    self.manager.log("DEBUG", f"[{session.id}] {direction} 空闲超时")
                    break
                if not data:
                    break
                dst.write(data)
                await dst.drain()
                if direction == "up":
                    self.manager.record_bytes(up=len(data), session=session)
                else:
                    self.manager.record_bytes(down=len(data), session=session)
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            try:
                if not dst.is_closing():
                    dst.write_eof()
            except (OSError, NotImplementedError):
                pass

    async def _relay_tcp(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        remote_reader: asyncio.StreamReader,
        remote_writer: asyncio.StreamWriter,
        session: SessionInfo,
    ) -> None:
        try:
            await asyncio.gather(
                self._pipe(client_reader, remote_writer, session, "up"),
                self._pipe(remote_reader, client_writer, session, "down"),
            )
        finally:
            remote_writer.close()
            try:
                await remote_writer.wait_closed()
            except (OSError, ConnectionError):
                pass

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session: SessionInfo,
        host: str,
        port: int,
    ) -> None:
        session.target = f"{host}:{port}"
        self.manager.log("INFO", f"[{session.id}] CONNECT {session.target} 用户={session.user}")
        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), CONNECT_TIMEOUT
            )
        except socket.gaierror:
            rep = REP_HOST_UNREACHABLE
        except ConnectionRefusedError:
            rep = REP_CONNECTION_REFUSED
        except asyncio.TimeoutError:
            rep = REP_TTL_EXPIRED
        except OSError as exc:
            self.manager.log("WARNING", f"[{session.id}] 连接 {session.target} 失败: {exc}")
            rep = REP_GENERAL_FAILURE
        else:
            sockname = remote_writer.get_extra_info("sockname")
            bind_host = sockname[0] if sockname else "0.0.0.0"
            bind_port = sockname[1] if sockname else 0
            writer.write(encode_reply(REP_SUCCEEDED, bind_host, bind_port))
            await writer.drain()
            await self._relay_tcp(reader, writer, remote_reader, remote_writer, session)
            return

        self.manager.record_error()
        writer.write(encode_reply(rep))
        await writer.drain()
        self.manager.log("WARNING", f"[{session.id}] CONNECT {session.target} 失败: {REPLY_NAMES.get(rep)}")

    async def _handle_bind(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session: SessionInfo,
        host: str,
        port: int,
    ) -> None:
        session.target = f"BIND {host}:{port}"
        self.manager.log("INFO", f"[{session.id}] BIND 请求 {session.target} 用户={session.user}")
        inbound_future: asyncio.Future = asyncio.get_running_loop().create_future()
        listen_host = self.config.listen_host

        async def _accept(in_reader: asyncio.StreamReader, in_writer: asyncio.StreamWriter):
            if not inbound_future.done():
                inbound_future.set_result((in_reader, in_writer))
            else:
                in_writer.close()

        try:
            listener = await asyncio.start_server(_accept, listen_host, 0)
        except OSError as exc:
            self.manager.record_error()
            writer.write(encode_reply(REP_GENERAL_FAILURE))
            await writer.drain()
            self.manager.log("ERROR", f"[{session.id}] BIND 监听失败: {exc}")
            return

        async with listener:
            sockname = listener.sockets[0].getsockname()
            adv_host = self._advertised_host(sockname[0])
            writer.write(encode_reply(REP_SUCCEEDED, adv_host, sockname[1]))
            await writer.drain()
            try:
                in_reader, in_writer = await asyncio.wait_for(inbound_future, BIND_TIMEOUT)
            except asyncio.TimeoutError:
                writer.write(encode_reply(REP_TTL_EXPIRED))
                await writer.drain()
                self.manager.log("WARNING", f"[{session.id}] BIND 等待入站连接超时")
                return
            peer = in_writer.get_extra_info("peername")
            peer_host = peer[0] if peer else "0.0.0.0"
            peer_port = peer[1] if peer else 0
            writer.write(encode_reply(REP_SUCCEEDED, peer_host, peer_port))
            await writer.drain()
            await self._relay_tcp(reader, writer, in_reader, in_writer, session)

    def _advertised_host(self, local_host: str) -> str:
        if local_host and local_host not in ("0.0.0.0", "::", "::0"):
            return local_host
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect(("8.8.8.8", 80))
                return probe.getsockname()[0]
        except OSError:
            return "127.0.0.1"

    # ---------------- UDP ASSOCIATE ----------------

    async def _handle_udp_associate(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, session: SessionInfo
    ) -> None:
        peer = writer.get_extra_info("peername")
        client_addr = (peer[0], peer[1]) if peer else ("127.0.0.1", 0)
        local = writer.get_extra_info("sockname")
        adv_host = self._advertised_host(local[0] if local else self.config.listen_host)
        loop = asyncio.get_running_loop()
        relay = _UdpClientRelay(self, client_addr, session)
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: relay,
                local_addr=(self.config.listen_host, 0),
            )
        except OSError as exc:
            self.manager.record_error()
            writer.write(encode_reply(REP_GENERAL_FAILURE))
            await writer.drain()
            self.manager.log("ERROR", f"[{session.id}] 分配 UDP 端口失败: {exc}")
            return
        relay.transport = transport  # type: ignore[assignment]
        udp_port = transport.get_extra_info("sockname")[1]
        session.target = f"UDP 中继 :{udp_port}"
        writer.write(encode_reply(REP_SUCCEEDED, adv_host, udp_port))
        await writer.drain()
        self.manager.log("INFO", f"[{session.id}] UDP ASSOCIATE 已分配 {adv_host}:{udp_port}")

        cleanup = asyncio.create_task(self._udp_cleanup(relay))
        self._bg_tasks.add(cleanup)
        try:
            # The TCP control connection must remain open for the UDP relay to exist.
            while True:
                data = await reader.read(1)
                if not data:
                    break
                self.manager.log("DEBUG", f"[{session.id}] 忽略 TCP 控制连接上的意外数据")
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            cleanup.cancel()
            self._bg_tasks.discard(cleanup)
            if not transport.is_closing():
                transport.close()
            self._close_udp_remotes()
            self.manager.log("INFO", f"[{session.id}] UDP 中继已关闭")

    async def _udp_cleanup(self, relay: _UdpClientRelay) -> None:
        while True:
            await asyncio.sleep(min(self.config.udp_timeout, 10))
            now = time.monotonic()
            for key, entry in list(self.udp_remotes.items()):
                if now - entry[1] > self.config.udp_timeout:
                    transport = entry[0]
                    if not transport.is_closing():
                        transport.close()
                    self.udp_remotes.pop(key, None)
            for key, entry in list(self._fragments.items()):
                if now - entry[2] > self.config.udp_timeout:
                    self._fragments.pop(key, None)

    def on_udp_datagram(self, data: bytes, addr: tuple, relay: _UdpClientRelay) -> None:
        parsed = decode_udp_header(data)
        if parsed is None:
            self.manager.log("DEBUG", f"丢弃畸形 UDP 数据包 (来自 {addr})")
            return
        rsv, frag, host, port, payload = parsed
        if not payload:
            return
        allowed, reason = check_acl(host, self.config)
        if not allowed:
            self.manager.log("WARNING", f"UDP ACL 拒绝 {host}:{port} ({reason})")
            return

        session = relay.session
        self.manager.record_udp_packet()
        self.manager.record_bytes(up=len(payload), session=session)

        if frag != 0:
            key = (addr, host, port)
            now = time.monotonic()
            for fkey, entry in list(self._fragments.items()):
                if now - entry[2] > self.config.udp_timeout:
                    self._fragments.pop(fkey, None)
            if frag & 0x80:
                pending = self._fragments.pop(key, None)
                if pending is None:
                    return
                header, buf, _ = pending
                buf.extend(payload)
                if len(buf) > MAX_UDP_PAYLOAD:
                    self.manager.log("WARNING", "UDP 分片重组超出长度限制")
                    return
                full = header + bytes(buf)
                decoded = decode_udp_header(full)
                if decoded is None:
                    return
                frag, host, port, payload = decoded[1], decoded[2], decoded[3], decoded[4]
            else:
                pending = self._fragments.get(key)
                if pending is None:
                    if len(self._fragments) > 256:
                        self._fragments.clear()
                    header = data[: len(data) - len(payload)]
                    self._fragments[key] = (header, bytearray(payload), now)
                else:
                    pending[1].extend(payload)
                    pending[2] = now
                return

        task = asyncio.create_task(self._forward_udp(relay, host, port, payload))
        self._bg_tasks.add(task)

        def _done(done_task: asyncio.Task) -> None:
            self._bg_tasks.discard(done_task)
            if not done_task.cancelled() and done_task.exception() is not None:
                self.manager.record_error()
                self.manager.log("ERROR", f"UDP 转发异常: {done_task.exception()}")

        task.add_done_callback(_done)

    async def _forward_udp(self, relay: _UdpClientRelay, host: str, port: int, payload: bytes) -> None:
        loop = asyncio.get_running_loop()
        # Match the address family of the client's TCP control connection.
        try:
            family_hint = socket.AF_INET6 if ":" in relay.client_addr[0] else socket.AF_INET
        except (TypeError, IndexError):
            family_hint = socket.AF_UNSPEC
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, port, family=family_hint, type=socket.SOCK_DGRAM), timeout=5
            )
        except (OSError, asyncio.TimeoutError) as exc:
            self.manager.log("WARNING", f"UDP 目标解析失败 {host}:{port}: {exc}")
            return
        if not infos:
            return
        family, _, _, _, sockaddr = infos[0]
        key = (family, sockaddr[0], sockaddr[1])
        entry = self.udp_remotes.get(key)
        transport = entry[0] if entry else None
        if transport is None or transport.is_closing():
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: _UdpRemoteProtocol(relay, self, key),
                    family=family,
                    remote_addr=sockaddr,
                )
            except OSError as exc:
                self.manager.log("WARNING", f"UDP 发送失败 {host}:{port}: {exc}")
                return
            self.udp_remotes[key] = [transport, time.monotonic()]
        else:
            entry[1] = time.monotonic()
        try:
            transport.sendto(payload)
        except OSError as exc:
            self.manager.log("WARNING", f"UDP 发送失败 {host}:{port}: {exc}")
