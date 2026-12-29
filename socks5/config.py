"""Configuration model with JSON persistence and validation."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

PASSWD_MASK = "********"
VALID_ACL_MODES = {"off", "allow", "deny"}
VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR"}


@dataclass
class Config:
    listen_host: str = "127.0.0.1"
    listen_port: int = 1080
    ui_host: str = "127.0.0.1"
    ui_port: int = 8080
    auth_enabled: bool = False
    username: str = ""
    password: str = ""
    acl_mode: str = "off"  # off | allow | deny
    acl_rules: list[str] = field(default_factory=list)
    max_connections: int = 200
    idle_timeout: int = 300
    udp_timeout: int = 60
    log_level: str = "INFO"

    def validate(self) -> None:
        for name in ("listen_host", "ui_host"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} 不能为空")
        for name in ("listen_port", "ui_port"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or not (1 <= value <= 65535):
                raise ValueError(f"{name} 必须在 1-65535 之间")
        if self.listen_port == self.ui_port and self.listen_host == self.ui_host:
            raise ValueError("代理端口与管理面板端口不能相同")
        if self.auth_enabled:
            if not self.username or not self.password:
                raise ValueError("开启认证时必须填写用户名和密码")
            if any(ord(c) < 32 for c in self.username + self.password):
                raise ValueError("用户名和密码不能包含控制字符")
            if len(self.username) > 255 or len(self.password) > 255:
                raise ValueError("用户名和密码长度不能超过 255 字节")
        if self.acl_mode not in VALID_ACL_MODES:
            raise ValueError("acl_mode 必须是 off / allow / deny")
        if not isinstance(self.acl_rules, list) or any(
            not isinstance(r, str) or not r.strip() for r in self.acl_rules
        ):
            raise ValueError("acl_rules 必须是非空字符串列表")
        for name, low, high in (
            ("max_connections", 1, 10000),
            ("idle_timeout", 5, 86400),
            ("udp_timeout", 1, 3600),
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or not (low <= value <= high):
                raise ValueError(f"{name} 必须在 {low}-{high} 之间")
        if self.log_level not in VALID_LOG_LEVELS:
            raise ValueError("log_level 必须是 DEBUG / INFO / WARNING / ERROR")

    def to_dict(self, mask_password: bool = True) -> dict:
        data = asdict(self)
        if mask_password:
            data["password"] = PASSWD_MASK if self.password else ""
        return data

    @classmethod
    def from_dict(cls, data: dict, base: Config | None = None) -> "Config":
        current = asdict(base) if base is not None else {}
        merged = {**current, **data}
        allowed = set(asdict(cls()).keys())
        unknown = set(merged) - allowed
        if unknown:
            raise ValueError(f"未知配置项: {', '.join(sorted(unknown))}")

        # Keep the existing password when the UI sends back the mask placeholder.
        if merged.get("password") == PASSWD_MASK and base is not None:
            merged["password"] = base.password

        for key in ("listen_port", "ui_port", "max_connections", "idle_timeout", "udp_timeout"):
            if key in merged and isinstance(merged[key], str):
                try:
                    merged[key] = int(merged[key])
                except ValueError as exc:
                    raise ValueError(f"{key} 必须是整数") from exc

        for key in ("auth_enabled",):
            if key in merged and isinstance(merged[key], str):
                merged[key] = merged[key].lower() in ("true", "1", "yes", "on")

        merged["acl_rules"] = [
            r.strip() for r in (merged.get("acl_rules") or []) if isinstance(r, str) and r.strip()
        ]
        merged["log_level"] = str(merged.get("log_level", "INFO")).upper()
        merged["acl_mode"] = str(merged.get("acl_mode", "off")).lower()

        cfg = cls(**merged)
        cfg.validate()
        return cfg

    @classmethod
    def load(cls, path: Path) -> "Config":
        if not path.exists():
            return cls()
        with path.open("r", encoding="utf-8") as fp:
            data = json.load(fp)
        if not isinstance(data, dict):
            raise ValueError("配置文件顶层必须是 JSON 对象")
        return cls.from_dict(data)

    def save(self, path: Path) -> None:
        self.validate()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as fp:
            json.dump(self.to_dict(mask_password=False), fp, ensure_ascii=False, indent=2)
            fp.write("\n")
        tmp.replace(path)
