"""Declarative access policy for HTTP routes and safe CLI commands."""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ServiceRule:
    name: str
    upstream: str
    secret_name: str
    header_name: str = "Authorization"
    header_prefix: str = "Bearer "
    allowed_methods: tuple[str, ...] = ("GET",)
    allowed_paths: tuple[str, ...] = ("/*",)

    def allows(self, method: str, path: str) -> bool:
        if method.upper() not in {m.upper() for m in self.allowed_methods}:
            return False
        clean_path = "/" + path.lstrip("/")
        return any(fnmatch.fnmatch(clean_path, pat) for pat in self.allowed_paths)


@dataclass(frozen=True)
class CommandRule:
    name: str
    argv: tuple[str, ...]
    secret_envs: tuple[str, ...] = ()
    allow_extra_args: bool = False


@dataclass
class Policy:
    services: dict[str, ServiceRule] = field(default_factory=dict)
    commands: dict[str, CommandRule] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        services: dict[str, ServiceRule] = {}
        for name, cfg in (data.get("services") or {}).items():
            services[name] = ServiceRule(
                name=name,
                upstream=str(cfg["upstream"]).rstrip("/"),
                secret_name=str(cfg["secret_name"]),
                header_name=str(cfg.get("header_name", "Authorization")),
                header_prefix=str(cfg.get("header_prefix", "Bearer ")),
                allowed_methods=tuple(cfg.get("allowed_methods", ["GET"])),
                allowed_paths=tuple(cfg.get("allowed_paths", ["/*"])),
            )
        commands: dict[str, CommandRule] = {}
        for name, cfg in (data.get("commands") or {}).items():
            commands[name] = CommandRule(
                name=name,
                argv=tuple(str(a) for a in cfg["argv"]),
                secret_envs=tuple(str(e) for e in cfg.get("secret_envs", [])),
                allow_extra_args=bool(cfg.get("allow_extra_args", False)),
            )
        return cls(services=services, commands=commands)

    @classmethod
    def from_file(cls, path: Path) -> "Policy":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def required_secret_names(self) -> set[str]:
        names = {s.secret_name for s in self.services.values()}
        for cmd in self.commands.values():
            names.update(cmd.secret_envs)
        return names
