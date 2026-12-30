# AgentProof Claude Code Plugin

Front door: https://aioceanblue.com/agentproof/
MCP (live): https://agentproofchain.com/mcp — 10 tools, v0.3.0
Pilot: $998 one-time — https://buy.stripe.com/fZu6oG7UH9Nr0cPdosa7E3j

Install:
  /plugin marketplace add cipherxsniper/agentproof
  /plugin install agentproof@agentproof-marketplace

Direct:
  claude mcp add --transport http agentproof https://agentproofchain.com/mcp

## What it does

Hooks sign every tool call Claude Code reports: intent, outcome, subagent id, session start and end. The model
is not involved. Needs Python 3.9 or newer and nothing else. Everything is in `~/.agentproof/claude-code/`:

- `logs/<session>.jsonl` the signed log. Tool inputs, outputs and errors are keyed commitments, never raw.
- `receipts/<session>.md` a one-page receipt, rewritten after every turn, with the command that verifies it.
- `key.json` this machine's signing key. Keep it private. `pubkey.txt` is the part to share.

If an event cannot be signed, your work continues, you see one message, and the gap is recorded.

| Option | Default | |
|---|---|---|
| `strict` | off | Block a tool call that cannot be signed |
| `home` | `~/.agentproof/claude-code` | Where logs and receipts go |
| `signer`, `signer_token`, `signer_pubkey` | empty | Use a separate signer process, so Claude cannot read the key |
| `notary_log_id`, `notary_log_key` | empty (off) | After a turn, at most once a minute, send ONLY the log's head hash to the hosted notary |

Each hook starts Python once. Measured on one Windows 10 laptop: about 270 ms per hook, so roughly half a second
per tool call; most of it is starting bash and Python. Measure yours: `python tests/plugin_hooks_check.py --latency`.

In the default mode the key is in your own account, so an agent running there could read it or turn the hooks off.
See [what each mode proves](../../SECURITY.md#claude-code-plugin-what-each-mode-proves).
