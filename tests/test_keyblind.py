"""Security and end-to-end tests for keyblind."""

import base64
import json
import sys
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from keyblind.policy import Policy
from keyblind.proxy import create_proxy_server
from keyblind.runner import run_policy_command
from keyblind.vault import SecretVault


class EchoUpstreamHandler(BaseHTTPRequestHandler):
    """Mock upstream that intentionally echoes the Authorization header to test scrubbing."""

    def log_message(self, format, *args):
        return

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        token = auth.replace("Bearer ", "")
        b64 = base64.b64encode(token.encode()).decode()
        payload = json.dumps(
            {
                "path": self.path,
                "leaked_raw": auth,
                "leaked_b64": b64,
                "status": "ok",
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "session=secret-cookie")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class TestKeyblind(unittest.TestCase):
    def test_vault_scrubs_raw_base64_and_urlencoded(self) -> None:
        secret = "sk_live_super+secret/12345"
        vault = SecretVault({"DEPLOY_KEY": secret})
        b64 = base64.b64encode(secret.encode()).decode()
        url_enc = urllib.parse.quote(secret, safe="")
        raw = f"raw={secret} b64={b64} url={url_enc}"
        scrubbed = vault.scrub(raw)
        self.assertNotIn(secret, scrubbed)
        self.assertNotIn(b64, scrubbed)
        self.assertNotIn(url_enc, scrubbed)
        self.assertEqual(scrubbed.count("[REDACTED:DEPLOY_KEY]"), 3)

    def test_proxy_injects_upstream_and_scrubs_response(self) -> None:
        upstream = HTTPServer(("127.0.0.1", 0), EchoUpstreamHandler)
        u_port = upstream.server_address[1]
        u_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        u_thread.start()

        secret = "ghp_real_secret_token_99999"
        policy = Policy.from_dict(
            {
                "services": {
                    "mockapi": {
                        "upstream": f"http://127.0.0.1:{u_port}",
                        "secret_name": "API_KEY",
                        "allowed_methods": ["GET"],
                        "allowed_paths": ["/logs/*"],
                    }
                }
            }
        )
        vault = SecretVault({"API_KEY": secret})
        proxy = create_proxy_server("127.0.0.1", 0, policy, vault)
        p_port = proxy.server_address[1]
        p_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        p_thread.start()

        try:
            # 1) Allowed GET /mockapi/logs/app1 -> secret injected upstream, scrubbed on return
            with urllib.request.urlopen(f"http://127.0.0.1:{p_port}/mockapi/logs/app1") as r:
                self.assertEqual(r.status, 200)
                self.assertIsNone(r.headers.get("Set-Cookie"))
                body = json.loads(r.read().decode())
                self.assertEqual(body["path"], "/logs/app1")
                self.assertEqual(body["status"], "ok")
                self.assertNotIn(secret, json.dumps(body))
                self.assertIn("[REDACTED:API_KEY]", body["leaked_raw"])
                self.assertIn("[REDACTED:API_KEY]", body["leaked_b64"])

            # 2) Disallowed path -> 403
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{p_port}/mockapi/admin/keys")
            self.assertEqual(ctx.exception.code, 403)

            # 3) Disallowed method DELETE -> 403
            req = urllib.request.Request(
                f"http://127.0.0.1:{p_port}/mockapi/logs/app1", method="DELETE"
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(req)
            self.assertEqual(ctx2.exception.code, 403)
        finally:
            proxy.shutdown()
            proxy.server_close()
            upstream.shutdown()
            upstream.server_close()

    def test_runner_injects_only_in_child_and_scrubs_output(self) -> None:
        secret = "vercel_deploy_secret_abc123"
        policy = Policy.from_dict(
            {
                "commands": {
                    "deploy": {
                        "argv": [
                            sys.executable,
                            "-c",
                            "import os, sys; print('KEY=' + os.environ['DEPLOY_KEY']); print('ERR=' + os.environ['DEPLOY_KEY'], file=sys.stderr)",
                        ],
                        "secret_envs": ["DEPLOY_KEY"],
                        "allow_extra_args": False,
                    }
                }
            }
        )
        vault = SecretVault({"DEPLOY_KEY": secret})
        res = run_policy_command(policy, vault, "deploy")
        self.assertEqual(res.returncode, 0)
        self.assertNotIn(secret, res.stdout)
        self.assertNotIn(secret, res.stderr)
        self.assertIn("[REDACTED:DEPLOY_KEY]", res.stdout)
        self.assertIn("[REDACTED:DEPLOY_KEY]", res.stderr)

        with self.assertRaises(PermissionError):
            run_policy_command(policy, vault, "deploy", extra_args=["--evil"])


if __name__ == "__main__":
    unittest.main()
