"""CLI entrypoint for keyblind."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .policy import Policy
from .proxy import create_proxy_server
from .runner import run_policy_command
from .vault import SecretVault


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="keyblind",
        description="Zero-secret credential proxy and command runner for AI agents.",
    )
    parser.add_argument("--policy", type=Path, default=Path("policy.json"), help="Path to policy JSON")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_proxy = sub.add_parser("proxy", help="Start local credential-injecting HTTP proxy")
    p_proxy.add_argument("--host", default="127.0.0.1")
    p_proxy.add_argument("--port", type=int, default=8787)

    p_exec = sub.add_parser("exec", help="Run an allowlisted command with scrubbed output")
    p_exec.add_argument("name", help="Command alias defined in policy.json")
    p_exec.add_argument("args", nargs="*", help="Optional extra arguments if permitted")

    args = parser.parse_args(argv)
    policy = Policy.from_file(args.policy)
    vault = SecretVault.from_env(policy.required_secret_names())

    if args.subcommand == "proxy":
        server = create_proxy_server(args.host, args.port, policy, vault)
        print(f"keyblind proxy listening on http://{args.host}:{args.port} (secrets stay out of agent reach)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
        return 0

    if args.subcommand == "exec":
        res = run_policy_command(policy, vault, args.name, args.args)
        if res.stdout:
            sys.stdout.write(res.stdout)
        if res.stderr:
            sys.stderr.write(res.stderr)
        return res.returncode

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
