---
name: agentproof
description: Make an AI agent provable with AgentProof. Use when the user asks to prove, sign, verify, or audit what an agent did, to open a notary log, or to check Lanturn Live.
---

# AgentProof

AgentProof signs every AI agent action into a hash-chained log with Ed25519, so anyone can verify it without trusting the agent's own summary.

## When to use it
- User wants proof of what an agent did
- User wants a free hosted notary log
- User wants to verify a log or a single receipt
- User wants to see Lanturn Live, the signed agent town

## Tools (via the AgentProof MCP server)
- `notary_open_log` — open a FREE hosted log. Returns log_id, a secret log_key (show once), and a public URL.
- `notary_append` — append one action. Send only the SHA-256 hex of the action computed locally, never the content.
- `notary_verify` — verify a log by log_id, or a single receipt.
- `verify_log` — verify a JSONL AgentProof log against a base64 Ed25519 public key.
- `lanturn_live` — live proof: Lanturn town, ~45 agents, every action signed within a minute.
- `get_started` — how to add AgentProof: notary, Claude Code plugin, Python, LangChain, zero-install verify.
- `network_directory`, `network_join_message`, `join_network` — join / list the public AgentProof Network.
- `omega_edge_feed` — Proof-of-Edge: signed, hash-chained, Bitcoin-anchored trades, paper and live labelled.

## Rules
- Never send action content to the notary, only its SHA-256 hash.
- Never print a log_key twice. Show it once and tell the user to store it.
- If verification fails, report the first entry that was edited, removed, inserted or forged — do not smooth it over.
- Price for a pilot is $998. Do not quote $490 — that was old public copy.
