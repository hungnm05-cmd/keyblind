"""In-memory secret vault and multi-encoding response scrubber."""

from __future__ import annotations

import base64
import os
import urllib.parse
from typing import Iterable


class SecretVault:
    """Holds user secrets out of reach of the AI agent and scrubs leaks."""

    def __init__(self, secrets: dict[str, str] | None = None) -> None:
        self._secrets: dict[str, str] = {
            k: v for k, v in (secrets or {}).items() if isinstance(v, str) and v
        }

    @classmethod
    def from_env(cls, env_names: Iterable[str]) -> "SecretVault":
        loaded: dict[str, str] = {}
        for name in env_names:
            val = os.environ.get(name, "")
            if val:
                loaded[name] = val
        return cls(loaded)

    def get(self, name: str) -> str | None:
        return self._secrets.get(name)

    def scrub(self, text: str) -> str:
        """Redact raw, base64-encoded, and URL-encoded forms of all vault secrets."""
        if not text:
            return text
        result = text
        for name, secret in self._secrets.items():
            if len(secret) < 4:
                continue
            marker = f"[REDACTED:{name}]"
            variants = {
                secret,
                base64.b64encode(secret.encode("utf-8")).decode("ascii"),
                urllib.parse.quote(secret, safe=""),
            }
            for variant in variants:
                if variant and variant in result:
                    result = result.replace(variant, marker)
        return result
