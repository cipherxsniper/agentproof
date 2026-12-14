# agentproof

**Cryptographically signed, tamper-evident audit logs for autonomous agents.**

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Signing: Ed25519](https://img.shields.io/badge/signing-Ed25519-success)
![Chain: SHA-256](https://img.shields.io/badge/chain-SHA--256-success)
![Verifies offline](https://img.shields.io/badge/verify-offline-success)

As more tools let AI agents run code, call APIs, and modify files autonomously,
there's usually no way to verify — after the fact, or from outside the agent's
own self-report — what it actually did. `agentproof` gives any agent a way to
sign every action it takes into a hash-chained log, so the record can be
independently verified by anyone, without trusting the agent's own summary of
events.

Each log entry is signed with Ed25519 and references the SHA-256 hash of the
entry before it. Editing, deleting, or inserting an entry breaks the chain in a
way `verify()` will always catch.

## Features

- **Ed25519 signatures + SHA-256 hash chain** — every entry is signed and bound to the one before it.
- **Verifiable offline, by anyone** — a third party checks a log against a published public key; no server and no trust in the agent required.
- **Tamper-evident** — any edit, deletion, or insertion breaks `verify()`.
- **Key rotation** — roll signing keys while keeping the chain continuously verifiable (`rotate_key`, `verify_chain_history`).
- **Replay** — walk a verified log back as a structured event stream (`replay_log`).
- **Flexible key sources** — direct argument, environment variable, or keyfile, so it works on ephemeral/serverless hosts with no persistent disk.
- **Small and portable** — pure Python, a single dependency (`cryptography`), Python 3.9+.
- **Hosted MCP server + Claude Code plugin** — drop-in for agent frameworks.

## Requirements

- Python 3.9 or newer
- One dependency: [`cryptography`](https://pypi.org/project/cryptography/) (≥ 41.0)

## Install

```bash
pip install git+https://github.com/cipherxsniper/agentproof.git
```

## Quick start

```python
from agentproof import sign_event, verify_log

sign_event(
    "agent.log",
    "tool_call",
    {"tool": "read_file", "args": {"path": "config.yaml"}},
)

ok, message = verify_log("agent.log")
print(ok, message)  # True, "1 entries verified, chain intact"
```

Or with the class wrapper, if you're signing many events against the same log
and key:

```python
from agentproof import ProofChain

chain = ProofChain("agent.log", signing_key=my_key_bytes)
chain.sign_event("tool_call", {"tool": "run_bash", "cmd": "pytest"})
chain.sign_event("model_decision", {"chose": "retry", "reason": "timeout"})
ok, msg = chain.verify()
```

## Keys

Generate a key:

```bash
agentproof keygen
# AGENTPROOF_SIGNING_KEY=<base64 string>
```

`agentproof` resolves a signing key in this order:

1. `signing_key=` passed directly to a function call (raw bytes or base64 str)
2. `AGENTPROOF_SIGNING_KEY` environment variable (base64) — works on platforms
   with no persistent filesystem (Render, Fly, Lambda, etc.)
3. `keyfile=` passed directly (path to a JSON file: `{"secret": [...]}` or a raw
   JSON array of 32 ints)
4. `AGENTPROOF_KEYFILE` environment variable (path to the same format)

No placeholder key is ever silently substituted — if none of the above resolve,
you get a clear `ProofChainError`.

## Verifying someone else's log

If you didn't sign the log yourself, verify it against the signer's published
public key instead of your own private key:

```python
from agentproof import verify_log
import base64

pubkey = base64.b64decode("their-published-public-key==")
ok, msg = verify_log("their_agent.log", pubkey_bytes=pubkey)
```

Publish your own public key with:

```bash
agentproof pubkey
```

## CLI

```bash
agentproof keygen                          # generate a new key
agentproof verify path/to/agent.log        # verify using your own resolved key
agentproof verify log.jsonl --pubkey B64   # verify against a specific public key
agentproof pubkey                          # print your public key to share
```

## Public API

```text
sign_event(log_path, event_type, payload, ...)   # append one signed entry
verify_log(log_path, ...)                         # verify a whole log
ProofChain(log_path, signing_key=...)             # reusable signer/verifier
generate_key()                                    # new Ed25519 keypair
export_public_key(...)                            # derive the shareable public key
rotate_key(...)                                   # roll the signing key, chain intact
verify_chain_history(...)                         # verify across key rotations
replay_log(log_path, ...)                         # stream back a verified log
ProofChainError                                   # raised on any resolution/verification failure
```

## What this doesn't do

`agentproof` proves that a specific key signed a specific sequence of events,
and that the sequence hasn't been altered since. It does **not** verify that the
*content* of an event is true — if an agent lies about what a tool call returned
and then signs that lie, the signature is still valid. Signing happens at the
point your code calls `sign_event`, so the honesty guarantee is only as strong
as what you choose to log, and when.

## MCP server (live)

AgentProof runs as a hosted MCP server:

- **Endpoint:** https://agentproofchain.com/mcp (streamable HTTP, stateless)
- **MCP Registry:** `com.agentproofchain/agentproof` v0.3.0 — 10 tools
- **Front door:** https://aioceanblue.com/agentproof/

Tools include the production notary (`notary_open_log`, `notary_append`,
`notary_verify`), `verify_log`, `lanturn_live`, `get_started`,
`network_directory`, `network_join_message`, `join_network`, and
`omega_edge_feed`.

## Claude Code plugin

This repo ships the AgentProof Claude Code plugin. Install it:

```bash
/plugin marketplace add cipherxsniper/agentproof
/plugin install agentproof@agentproof-marketplace
```

Or connect the MCP server directly:

```bash
claude mcp add --transport http agentproof https://agentproofchain.com/mcp
```

## Links

- **Website:** https://agentproofchain.com
- **Try it (free, in-browser tamper demo):** https://agentproofchain.com/try/
- **Live verified chain:** https://agentproofchain.com/live/

## Pilot

Founding pilot — **$998 one-time.** Details and sign-up:
https://agentproofchain.com/pilot/

## License

MIT — see [LICENSE](LICENSE).
