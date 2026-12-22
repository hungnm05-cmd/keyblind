# keyblind

**Zero-Secret Execution Proxy & Command Runner for AI Agents.**

When AI agents run `deploy`, inspect CI/production logs, or query APIs, passing `.env` files or API keys into the agent's shell risks leaking credentials into LLM prompts, context windows, and tool logs.

`keyblind` sits between your **AI Agent** and your **real credentials**:
- **The Agent never sees or holds any API key.**
- **HTTP Reverse Proxy (`keyblind proxy`):** Injects `Authorization` headers only in-memory for allowlisted routes/methods, strips `Set-Cookie` headers, and scrubs raw, base64, and URL-encoded secrets from all responses.
- **Policy-Gated Runner (`keyblind exec`):** Executes allowlisted CLI tasks (`shell=False`) with secrets injected only into the child process and scrubbed from `stdout`/`stderr`.

## Architecture

```text
[AI Agent] ──(no key)──▶ [keyblind proxy :8787] ──(+Bearer Secret)──▶ [GitHub / Vercel / Render]
     ▲                              │
     └── scrubbed response ─────────┘ (raw, base64 & URL-encoded secrets redacted)
```

## Quick Start

```bash
# 1. Run tests (zero external dependencies, Python 3.11+)
python3 -m unittest discover -s tests -v

# 2. Start the proxy in your own terminal (agent cannot read your env)
export GITHUB_TOKEN="ghp_..."
python3 -m keyblind.cli --policy policy.example.json proxy

# 3. Agent calls local proxy with zero credentials
curl http://127.0.0.1:8787/github-ro/user
```
