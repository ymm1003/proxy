"""Zero-dependency asyncio HTTP server for the local management console."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .config import Config
from .manager import ProxyManager

REASONS = {
    200: "OK",
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    500: "Internal Server Error",
}


class WebUI:
    def __init__(self, app):
        self.app = app
        self.manager: ProxyManager = app.manager
        if getattr(sys, "frozen", False):
            base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
            self.static_dir = base / "socks5" / "static"
        else:
            self.static_dir = Path(__file__).resolve().parent / "static"
        self._server: asyncio.AbstractServer | None = None

    @property
    def bound_address(self) -> tuple[str, int] | None:
        if self._server is None or not self._server.sockets:
            return None
        sockname = self._server.sockets[0].getsockname()
        return str(sockname[0]), int(sockname[1])

    async def start(self) -> tuple[str, int]:
        cfg = self.app.config
        self._server = await asyncio.start_server(
            self._handle,
            cfg.ui_host,
            cfg.ui_port,
            reuse_address=True,
        )
        addr = self.bound_address
        assert addr is not None
        print(f"  SOCKS5 proxy : {cfg.listen_host}:{cfg.listen_port}")
        print(f"  Web console  : http://{addr[0]}:{addr[1]}")
        return addr

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def rebind(self, host: str, port: int) -> tuple[str, int]:
        """Bind the console to a new address, then release the previous listener."""
        old = self._server
        old_addr = self.bound_address
        # Windows SO_REUSEADDR can bind an already-listening port; probe first
        # (unless the target is just the current listener being re-bound).
        if old_addr is None or old_addr[1] != port:
            probe_host = "127.0.0.1" if host == "0.0.0.0" else ("::1" if host == "::" else host)
            family = socket.AF_INET6 if ":" in probe_host else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.2)
                try:
                    probe.connect((probe_host, port))
                except OSError:
                    pass
                else:
                    raise ValueError(f"管理面板端口 {port} 已被占用")
        try:
            server = await asyncio.start_server(self._handle, host, port, reuse_address=True)
        except OSError as exc:
            raise ValueError(f"无法监听管理面板地址 {host}:{port}: {exc}") from exc
        sockname = server.sockets[0].getsockname()
        new_addr = (str(sockname[0]), int(sockname[1]))
        self._server = server
        if old is not None:
            old.close()
            # Do not await wait_closed() inline: the current HTTP request is still
            # handled by the old server, so waiting could deadlock this request.
            closing = asyncio.create_task(old.wait_closed())
            closing.add_done_callback(lambda _t: None)
        print(f"  Web console moved: http://{new_addr[0]}:{new_addr[1]}")
        return new_addr

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            lines = raw_head.decode("iso-8859-1").split("\r\n")
            method, target, _ = lines[0].split()
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()
            length = int(headers.get("content-length", "0") or 0)
            if length > 1024 * 1024:
                await self._send(writer, 400, b"Payload too large", "text/plain")
                return
            body = await asyncio.wait_for(reader.readexactly(length), 10) if length else b""

            if not self._check_origin(headers):
                await self._send(writer, 403, b'{"error": "Forbidden"}', "application/json")
                return

            parsed = urlparse(target)
            status, payload, content_type = await self._route(method, parsed.path, parsed.query, body)
            await self._send(writer, status, payload, content_type)
        except (EOFError, asyncio.IncompleteReadError, asyncio.TimeoutError, ValueError):
            pass
        except Exception as exc:
            self.manager.record_error()
            self.manager.log("ERROR", f"Web 控制台请求异常: {exc}")
            try:
                await self._send(
                    writer, 500, json.dumps({"error": str(exc)}).encode("utf-8"), "application/json"
                )
            except OSError:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    def _check_origin(self, headers: dict[str, str]) -> bool:
        cfg = self.app.config
        port = cfg.ui_port
        host = headers.get("host", "")
        host_name = host.split(":")[0].strip("[]").lower()
        allowed_hosts = {"127.0.0.1", "localhost", "::1", cfg.ui_host.lower()}
        if host and host_name not in allowed_hosts:
            return False
        origin = headers.get("origin")
        if origin:
            allowed_origins = {
                f"http://{cfg.ui_host}:{port}",
                f"http://127.0.0.1:{port}",
                f"http://localhost:{port}",
            }
            if origin not in allowed_origins:
                return False
        return True

    async def _route(self, method: str, path: str, query: str, body: bytes) -> tuple[int, bytes, str]:
        if method == "GET" and path in ("/", "/index.html"):
            index = self.static_dir / "index.html"
            if not index.exists():
                return 404, b"Management UI not found", "text/plain; charset=utf-8"
            return 200, index.read_bytes(), "text/html; charset=utf-8"

        if path.startswith("/api/"):
            return await self._api(method, path, query, body)
        return 404, b'{"error": "Not Found"}', "application/json; charset=utf-8"

    async def _api(self, method: str, path: str, query: str, body: bytes) -> tuple[int, bytes, str]:
        ctype = "application/json; charset=utf-8"
        params = parse_qs(query)

        def ok(data: dict | None = None) -> tuple[int, bytes, str]:
            return 200, json.dumps(data or {"ok": True}, ensure_ascii=False).encode("utf-8"), ctype

        def fail(code: int, message: str) -> tuple[int, bytes, str]:
            return code, json.dumps({"error": message}, ensure_ascii=False).encode("utf-8"), ctype

        if path == "/api/status" and method == "GET":
            return ok(self.manager.status())
        if path == "/api/connections" and method == "GET":
            return ok({"connections": self.manager.sessions()})
        if path == "/api/logs" and method == "GET":
            try:
                limit = int(params.get("limit", ["200"])[0])
            except ValueError:
                return fail(400, "limit 必须是整数")
            level = params.get("level", [None])[0]
            return ok({"logs": self.manager.logs(limit=max(1, min(limit, 500)), level=level)})
        if path == "/api/logs/clear" and method == "POST":
            self.manager.clear_logs()
            return ok()
        if path == "/api/config" and method == "GET":
            return ok(self.app.config.to_dict())
        if path == "/api/config" and method == "PUT":
            try:
                data = json.loads(body.decode("utf-8"))
                if not isinstance(data, dict):
                    return fail(400, "请求体必须是 JSON 对象")
                new_cfg = Config.from_dict(data, base=self.app.config)
                new_ui_addr = await self.app.apply_config(new_cfg)
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
                return fail(400, str(exc))
            result = self.app.config.to_dict()
            if new_ui_addr is not None:
                result["ui_addr"] = list(new_ui_addr)
            return ok(result)
        if path == "/api/start" and method == "POST":
            try:
                await self.app.start_proxy()
            except RuntimeError as exc:
                return fail(500, str(exc))
            return ok(self.manager.status())
        if path == "/api/stop" and method == "POST":
            await self.app.stop_proxy()
            return ok(self.manager.status())
        if path == "/api/restart" and method == "POST":
            try:
                await self.app.restart_proxy()
            except RuntimeError as exc:
                return fail(500, str(exc))
            return ok(self.manager.status())
        if path == "/api/kill" and method == "POST":
            session_id = params.get("id", [None])[0]
            if not session_id and body:
                try:
                    session_id = json.loads(body.decode("utf-8")).get("id")
                except (ValueError, UnicodeDecodeError, AttributeError):
                    pass
            if not session_id:
                return fail(400, "缺少会话 id")
            if not self.app.server.close_session(str(session_id)):
                return fail(404, "会话不存在")
            return ok()
        return fail(404, "Unknown API endpoint")

    @staticmethod
    async def _send(writer: asyncio.StreamWriter, status: int, body: bytes, content_type: str) -> None:
        reason = REASONS.get(status, "OK")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(head + body)
        await writer.drain()
