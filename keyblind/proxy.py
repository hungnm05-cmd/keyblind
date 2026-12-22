"""Local credential-injecting HTTP reverse proxy with response scrubbing."""

from __future__ import annotations

import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .policy import Policy
from .vault import SecretVault

BLOCKED_RESPONSE_HEADERS = {
    "set-cookie",
    "www-authenticate",
    "proxy-authenticate",
    "transfer-encoding",
    "connection",
    "content-length",
}


class KeyblindHandler(BaseHTTPRequestHandler):
    """Forwards allowlisted requests with injected credentials and scrubbed responses."""

    policy: Policy
    vault: SecretVault

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress default stderr logging to avoid leaking query strings or headers.
        return

    def _send_json(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self) -> None:
        parts = self.path.lstrip("/").split("/", 1)
        service_name = parts[0] if parts and parts[0] else ""
        sub_path = "/" + parts[1] if len(parts) > 1 else "/"

        rule = self.policy.services.get(service_name)
        if not rule:
            self._send_json(404, b'{"error":"unknown service"}')
            return

        path_only = sub_path.split("?", 1)[0]
        if not rule.allows(self.command, path_only):
            self._send_json(403, b'{"error":"method or path denied by keyblind policy"}')
            return

        secret = self.vault.get(rule.secret_name)
        if not secret:
            self._send_json(500, b'{"error":"vault secret not configured"}')
            return

        length = int(self.headers.get("Content-Length", "0") or "0")
        req_body = self.rfile.read(length) if length > 0 else None

        upstream_url = f"{rule.upstream}{sub_path}"
        headers = {
            "User-Agent": "keyblind-proxy/0.1",
            rule.header_name: f"{rule.header_prefix}{secret}",
        }
        if self.headers.get("Content-Type"):
            headers["Content-Type"] = self.headers["Content-Type"]
        if self.headers.get("Accept"):
            headers["Accept"] = self.headers["Accept"]

        req = urllib.request.Request(
            upstream_url, data=req_body, headers=headers, method=self.command
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read()
                self._write_scrubbed_response(resp.status, resp.headers.items(), raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            self._write_scrubbed_response(exc.code, exc.headers.items(), raw)
        except urllib.error.URLError as exc:
            msg = self.vault.scrub(str(exc)).encode("utf-8")
            self._send_json(502, b'{"error":"upstream_unreachable","detail":' + _json_bytes(msg) + b"}")

    def _write_scrubbed_response(self, status: int, resp_headers: Any, raw: bytes) -> None:
        text = raw.decode("utf-8", errors="replace")
        scrubbed = self.vault.scrub(text).encode("utf-8")
        self.send_response(status)
        for k, v in resp_headers:
            if k.lower() in BLOCKED_RESPONSE_HEADERS:
                continue
            self.send_header(k, self.vault.scrub(v))
        self.send_header("Content-Length", str(len(scrubbed)))
        self.end_headers()
        self.wfile.write(scrubbed)

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle()

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle()

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle()


def _json_bytes(data: bytes) -> bytes:
    import json

    return json.dumps(data.decode("utf-8", errors="replace")).encode("utf-8")


def create_proxy_server(
    host: str, port: int, policy: Policy, vault: SecretVault
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer for keyblind."""

    class BoundHandler(KeyblindHandler):
        pass

    BoundHandler.policy = policy
    BoundHandler.vault = vault
    return ThreadingHTTPServer((host, port), BoundHandler)
