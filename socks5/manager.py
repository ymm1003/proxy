"""Runtime state, access control, session tracking and structured logging."""

from __future__ import annotations

import ipaddress
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime

from .config import Config

LEVELS = {"DEBUG": 0, "INFO": 1, "WARNING": 2, "ERROR": 3}


def rule_matches(host: str, rule: str) -> bool:
    """Match a destination host against an exact, wildcard or CIDR rule."""
    host = host.strip().lower().rstrip(".")
    rule = rule.strip().lower().rstrip(".")
    if not host or not rule:
        return False
    if "/" in rule:
        try:
            network = ipaddress.ip_network(rule, strict=False)
            ip = ipaddress.ip_address(host)
            return ip.version == network.version and ip in network
        except ValueError:
            return False
    if rule.startswith("*."):
        suffix = rule[2:]
        return host.endswith("." + suffix) or host == suffix
    if rule.startswith("*"):
        return host.startswith(rule[1:])
    try:
        return str(ipaddress.ip_address(host)) == str(ipaddress.ip_address(rule))
    except ValueError:
        return host == rule


def check_acl(host: str, config: Config) -> tuple[bool, str | None]:
    """Return (allowed, reason)."""
    if config.acl_mode == "off":
        return True, None
    matched = any(rule_matches(host, rule) for rule in config.acl_rules)
    if config.acl_mode == "allow":
        return matched, ("命中允许规则" if matched else "不在允许列表中")
    return (not matched), ("命中拒绝规则" if matched else None)


@dataclass
class SessionInfo:
    id: str
    client: str
    target: str = "-"
    command: str = "CONNECT"
    user: str = "-"
    started_at: float = field(default_factory=time.time)
    bytes_up: int = 0
    bytes_down: int = 0

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "client": self.client,
            "target": self.target,
            "command": self.command,
            "user": self.user,
            "started_at": datetime.fromtimestamp(self.started_at).strftime("%H:%M:%S"),
            "duration": round(time.time() - self.started_at, 1),
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
        }


@dataclass
class LogEntry:
    timestamp: float
    level: str
    message: str

    def to_dict(self) -> dict:
        return {
            "time": datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S"),
            "level": self.level,
            "message": self.message,
        }


class ProxyManager:
    def __init__(self, config: Config, max_logs: int = 500):
        self.config = config
        self._lock = threading.Lock()
        self._log_entries: deque[LogEntry] = deque(maxlen=max_logs)
        self._sessions: dict[str, SessionInfo] = {}
        self._session_tasks: dict[str, object] = {}
        self.state = "stopped"
        self.started_at: float | None = None
        self.total_connections = 0
        self.bytes_up = 0
        self.bytes_down = 0
        self.udp_packets = 0
        self.errors = 0

    def log(self, level: str, message: str) -> None:
        if LEVELS.get(level, 1) < LEVELS.get(self.config.log_level, 1):
            return
        with self._lock:
            self._log_entries.append(LogEntry(time.time(), level, message))

    def logs(self, limit: int = 200, level: str | None = None) -> list[dict]:
        with self._lock:
            entries = list(self._log_entries)
        if level and level in LEVELS:
            entries = [e for e in entries if LEVELS[e.level] >= LEVELS[level]]
        return [e.to_dict() for e in entries[-limit:]]

    def clear_logs(self) -> None:
        with self._lock:
            self._log_entries.clear()

    def register_session(self, client: str, task: object = None) -> SessionInfo:
        session = SessionInfo(id=uuid.uuid4().hex[:8].upper(), client=client)
        with self._lock:
            self._sessions[session.id] = session
            if task is not None:
                self._session_tasks[session.id] = task
            self.total_connections += 1
        return session

    def unregister_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
            self._session_tasks.pop(session_id, None)

    def get_session_task(self, session_id: str):
        with self._lock:
            return self._session_tasks.get(session_id)

    def sessions(self) -> list[dict]:
        with self._lock:
            return [s.to_dict() for s in self._sessions.values()]

    def session_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def record_bytes(self, up: int = 0, down: int = 0, session: SessionInfo | None = None) -> None:
        with self._lock:
            self.bytes_up += up
            self.bytes_down += down
            if session is not None:
                session.bytes_up += up
                session.bytes_down += down

    def record_udp_packet(self, count: int = 1) -> None:
        with self._lock:
            self.udp_packets += count

    def record_error(self) -> None:
        with self._lock:
            self.errors += 1

    def status(self) -> dict:
        with self._lock:
            uptime = round(time.time() - self.started_at, 1) if self.started_at else 0
            return {
                "state": self.state,
                "listen_host": self.config.listen_host,
                "listen_port": self.config.listen_port,
                "ui_host": self.config.ui_host,
                "ui_port": self.config.ui_port,
                "auth_enabled": self.config.auth_enabled,
                "auth_user": self.config.username if self.config.auth_enabled else "",
                "acl_mode": self.config.acl_mode,
                "started_at": self.started_at,
                "uptime": uptime,
                "active_connections": len(self._sessions),
                "total_connections": self.total_connections,
                "bytes_up": self.bytes_up,
                "bytes_down": self.bytes_down,
                "udp_packets": self.udp_packets,
                "errors": self.errors,
            }
