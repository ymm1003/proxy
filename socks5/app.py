"""Application controller coordinating the SOCKS5 server and web console."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

from .config import Config
from .manager import ProxyManager
from .server import Socks5Server
from .webui import WebUI


class ProxyApp:
    def __init__(self, config_path: Path, config: Config | None = None):
        self.config_path = config_path
        self.config = config if config is not None else Config.load(config_path)
        self.manager = ProxyManager(self.config)
        self.server = Socks5Server(self.config, self.manager)
        self.webui = WebUI(self)
        self._stop_event = asyncio.Event()

    async def start_proxy(self) -> None:
        if self.manager.state == "running":
            return
        self.manager.state = "starting"
        try:
            await self.server.start()
        except OSError as exc:
            self.manager.state = "stopped"
            self.manager.record_error()
            self.manager.log("ERROR", f"启动代理失败: {exc}")
            raise RuntimeError(f"启动代理失败: {exc}") from exc
        self.manager.state = "running"
        self.manager.started_at = time.time()

    async def stop_proxy(self) -> None:
        if self.manager.state != "running":
            return
        self.manager.state = "stopping"
        await self.server.stop()
        self.manager.state = "stopped"
        self.manager.started_at = None

    async def restart_proxy(self) -> None:
        await self.stop_proxy()
        self.manager.clear_logs()
        await self.start_proxy()

    async def apply_config(self, new_config: Config, save: bool = True) -> tuple[str, int] | None:
        ui_changed = (
            new_config.ui_host != self.config.ui_host
            or new_config.ui_port != self.config.ui_port
        )
        new_ui_addr: tuple[str, int] | None = None
        if ui_changed and self.webui.bound_address is not None:
            # Bind the new console port first; on failure the old listener stays intact.
            new_ui_addr = await self.webui.rebind(new_config.ui_host, new_config.ui_port)
        was_running = self.manager.state == "running"
        if was_running:
            await self.stop_proxy()
        self.config = new_config
        self.manager.config = new_config
        self.server = Socks5Server(new_config, self.manager)
        if save:
            new_config.save(self.config_path)
            self.manager.log("INFO", f"配置已保存到 {self.config_path}")
        if was_running:
            await self.start_proxy()
        return new_ui_addr

    async def start(self) -> tuple[str, int]:
        ui_addr = await self.webui.start()
        try:
            await self.start_proxy()
        except RuntimeError:
            await self.webui.stop()
            raise
        return ui_addr

    async def shutdown(self) -> None:
        await self.stop_proxy()
        await self.webui.stop()

    async def run_forever(self) -> None:
        await self.start()
        self.manager.log("INFO", "按 Ctrl+C 退出")
        try:
            await self._stop_event.wait()
        except asyncio.CancelledError:
            pass
        finally:
            await self.shutdown()
