#!/usr/bin/env python3
"""SOCKS5 代理软件启动入口（Python 3.10+，零第三方依赖）。"""

from __future__ import annotations

import argparse
import asyncio
import signal
import sys
from pathlib import Path

from socks5 import __version__
from socks5.app import ProxyApp
from socks5.config import Config

DEFAULT_CONFIG = (
    Path(sys.executable).parent / "config.json"
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent / "config.json"
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SOCKS5 代理服务（支持 CONNECT / BIND / UDP ASSOCIATE、认证、ACL 与 Web 管理面板）"
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="配置文件路径 (默认 ./config.json)")
    parser.add_argument("--host", help="覆盖代理监听地址，例如 0.0.0.0")
    parser.add_argument("--port", type=int, help="覆盖代理端口，默认 1080")
    parser.add_argument("--ui-port", type=int, help="覆盖管理面板端口，默认 8080")
    parser.add_argument("--auth", nargs=2, metavar=("USER", "PASS"), help="启用用户名密码认证")
    parser.add_argument("--no-ui", action="store_true", help="仅启动代理，不启动 Web 管理面板")
    parser.add_argument("--no-proxy", action="store_true", help="仅启动管理面板，不自动启动代理")
    parser.add_argument("--version", action="version", version=f"SOCKS5 Proxy {__version__}")
    return parser.parse_args()


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass
    args = parse_args()
    try:
        cfg = Config.load(args.config)
        if args.host:
            cfg.listen_host = args.host
        if args.port:
            cfg.listen_port = args.port
        if args.ui_port:
            cfg.ui_port = args.ui_port
        if args.auth:
            cfg.username, cfg.password = args.auth
            cfg.auth_enabled = True
        cfg.validate()
    except Exception as exc:
        print(f"配置错误: {exc}", file=sys.stderr)
        sys.exit(1)

    app = ProxyApp(args.config, cfg)

    async def run() -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, app._stop_event.set)
            except NotImplementedError:
                pass
        if args.no_ui:
            await app.start_proxy()
            print(f"  SOCKS5 代理  : {cfg.listen_host}:{cfg.listen_port}（无管理面板）")
            print("  按 Ctrl+C 退出")
            try:
                await app._stop_event.wait()
            finally:
                await app.stop_proxy()
        else:
            await app.start()
            print("  按 Ctrl+C 退出")
            try:
                await app._stop_event.wait()
            finally:
                await app.shutdown()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        print(f"运行失败: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
