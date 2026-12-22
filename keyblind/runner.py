"""Policy-gated subprocess runner that isolates secrets from the calling agent."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass

from .policy import Policy
from .vault import SecretVault


@dataclass(frozen=True)
class ExecResult:
    returncode: int
    stdout: str
    stderr: str


def run_policy_command(
    policy: Policy,
    vault: SecretVault,
    command_name: str,
    extra_args: list[str] | None = None,
) -> ExecResult:
    """Run an allowlisted command with secrets injected only into child env."""
    rule = policy.commands.get(command_name)
    if not rule:
        raise KeyError(f"Command {command_name!r} is not allowlisted in policy.")

    extras = list(extra_args or [])
    if extras and not rule.allow_extra_args:
        raise PermissionError(f"Extra arguments are disabled for command {command_name!r}.")

    # Build minimal child environment: inherit non-secret PATH/HOME, inject only declared secrets.
    child_env = {
        k: v
        for k, v in os.environ.items()
        if k not in policy.required_secret_names()
    }
    for env_name in rule.secret_envs:
        val = vault.get(env_name)
        if not val:
            raise RuntimeError(f"Required vault secret {env_name!r} is missing.")
        child_env[env_name] = val

    proc = subprocess.run(
        [*rule.argv, *extras],
        env=child_env,
        capture_output=True,
        text=True,
        shell=False,
        timeout=60,
    )
    return ExecResult(
        returncode=proc.returncode,
        stdout=vault.scrub(proc.stdout),
        stderr=vault.scrub(proc.stderr),
    )
