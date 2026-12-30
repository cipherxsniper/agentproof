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
entry before it. Editing, inserting or reordering entries, or removing them from
the start or middle, makes `verify()` fail. **Removing the newest entries does
not**: what is left is a valid, shorter log. To catch that, compare the head hash
or entry count with a copy kept elsewhere (`--expect-head`, `--expect-count`, or an
[anchor](#anchoring--immutable-even-to-you)). The exact format and every rejection
rule are in [SPEC.md](SPEC.md).

## Status

- **Live hosted MCP server:** `https://agentproofchain.com/mcp` (Ed25519 + SHA-256; answering as `agentproof` v0.3.0).
- **Legal:** a Nevada business — Thomas Lee Harvey dba AgentProof.
- **Paper:** [*The Linked System*](https://aioceanblue.com/agentproof/linked-system/) (Doc `TLS-2026-1212-01`), with [on-chain verification](https://aioceanblue.com/agentproof/log/n4ktprnunkke4).
- **Roadmap & completion record:** [ROADMAP.md](ROADMAP.md) — every milestone dated and evidence-tagged.
- **Pricing:** open source **$0** · Verified Listing **$49/mo** · Founding Pilot **$998** one-time.

## Papers

- **[The Linked System](papers/the-linked-system.pdf)** (PDF) — Doc `TLS-2026-1212-01`.
  [Live page](https://aioceanblue.com/agentproof/linked-system/) · [on-chain verification](https://aioceanblue.com/agentproof/log/n4ktprnunkke4).
  SHA-256 `f785169b89ee6c796fe37b5edb0d1ad9f000be4b7948c3bf226e9482a06925ae`.

## Features

- **Ed25519 signatures + SHA-256 hash chain** — every entry is signed and bound to the one before it.
- **Verifiable offline, by anyone** — a third party checks a log against a published public key; no server and no trust in the agent required.
- **Tamper-evident** — any edit, insertion, reordering, or removal from the start or middle breaks `verify()`. Cutting off the end needs an expected head, a count or an anchor.
- **Key rotation** — the old key signs a handover naming the new key, so nobody else can attach their log to yours (`rotate_key`, `verify_chain_history`). Rotations made before 0.4 lack that signature and are reported as an unauthenticated legacy link.
- **External anchoring** — publish a checkpoint so that even the key holder cannot change the history before it without being caught (`make_anchor`, `verify_against_anchor`). See [Anchoring](#anchoring--immutable-even-to-you).
- **Boundary capture** — sign the *real* tool I/O (call args, results, file bytes before/after, command output, HTTP body) as a commitment, so the entry binds to the data that crossed the boundary, not to the agent's description of it (`Recorder`, `verify_artifact`). See [Boundary capture](#boundary-capture--prove-what-actually-happened).
- **Key→identity attestation** — bind a key to a domain/email/URL and let a verifier check that binding against the domain's own DNS or `.well-known`, so they learn *whose* key signed (`sign_identity`, `read_identity`, `verify_domain_binding`, `verify_dns_binding`). See [Identity](#identity--whose-key-is-this).
- **Auto-instrumentation** — make a whole toolset self-signing in one line, or sign a model's entire turn of tool calls (OpenAI, Anthropic, and MCP shapes) with no framework dependency (`instrument`, `record_tool_calls`). See [Auto-instrumentation](#auto-instrumentation).
- **Replay** — walk a verified log back as a structured event stream (`replay_log`).
- **Flexible key sources** — direct argument, environment variable, or keyfile, so it works on ephemeral/serverless hosts with no persistent disk.
- **Cross-platform** — Linux, macOS, and Windows; pure Python, a single dependency (`cryptography`), Python 3.9+.
- **Scales to long-running agents** — O(1) appends (the head is read by seeking to the end, not re-reading the whole log) and streaming verification (no whole-file load).
- **Claude Code plugin** — hooks sign every tool call Claude Code reports to them, without asking the model to.
- **Hosted MCP server** — a notary for hashes, for any agent framework.

## Requirements

- Python 3.9 or newer
- One dependency: [`cryptography`](https://pypi.org/project/cryptography/) (≥ 41.0)

## Install

```bash
pip install git+https://github.com/cipherxsniper/agentproof.git
```

## Quick start

```python
import os
from agentproof import sign_event, verify_log, generate_key

# one-time: make a signing key and expose it (or run `agentproof keygen` and
# export AGENTPROOF_SIGNING_KEY in your shell instead)
_, os.environ["AGENTPROOF_SIGNING_KEY"] = generate_key()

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

## Signed model evals

`agentproof-eval` signs your model's eval results so anyone can verify them in one click. No dependencies, MIT.
Install it from [PyPI](https://pypi.org/project/agentproof-eval/) or use the single file `tools/agentproof_eval.py`;
both work the same.

```bash
pip install agentproof-eval
agentproof-eval sign --claim "My-7B on HumanEval pass@1" --model me/my-7b \
    --field right=118 --field n=164 --file humaneval.jsonl
agentproof-eval verify          # checks ./exam_chain.jsonl against ./pubkey.txt
agentproof-eval badge me/my-7b  # model-card badge linking to the browser verifier
```

Upload `exam_chain.jsonl` and `pubkey.txt` to your Hugging Face repo. Then
`https://agentproofchain.com/verify-model/?repo=OWNER/REPO` checks every signature in the reader's browser.
Sign the failed runs too. Live example:
[cipherxsnier/ocean-blue-coder-3b-rft](https://huggingface.co/cipherxsnier/ocean-blue-coder-3b-rft) (9 signed
entries, including rejected and held training rounds and the published training dataset). More: [agentproofchain.com/evals](https://agentproofchain.com/evals/).

## CLI

```bash
agentproof keygen                          # generate a new key
agentproof verify path/to/agent.log        # verify using your own resolved key
agentproof verify log.jsonl --pubkey B64   # verify against a specific public key
agentproof pubkey                          # print your public key to share
agentproof verify log.jsonl --pubkey B64 --expect-head HASH --expect-count N   # also catches a cut-off end
agentproof anchor log.jsonl --pubkey B64   # print a checkpoint to publish
agentproof verify log.jsonl --pubkey B64 --anchor anchor.json
agentproof rotate old.jsonl new.jsonl --new-keyfile new.json   # hand over to a new key
agentproof verify new.jsonl --pubkey B64 --history             # check every earlier segment too
agentproof recover log.jsonl               # set a torn last line aside, never delete it
agentproof intents log.jsonl               # calls that started and have no outcome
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
make_anchor(log_path, label=...)                  # mint a checkpoint to publish externally
verify_against_anchor(log_path, anchor, ...)      # prove history matches a published anchor
Recorder(log_path=..., signing_key=...)           # boundary-capture signer (real tool I/O)
  .record()                                       #   decorator: sign real call args + result
  .record_file_mutation(path, fn)                 #   sign file SHA-256 before + after
  .record_command(argv)                           #   sign argv, exit, real stdout/stderr hash
  .record_http(method, url, status, body)         #   sign the real response-body hash
verify_artifact(entry, pubkey_bytes=, body=/path=, role=, opening=)  # which recorded role an artifact matches
recover_log(log_path, ...)                        # repair a torn last line, keeping the damaged bytes
open_intents(log_path, ...)                       # calls that started and never finished
sign_identity(chain, identity, kind="domain")     # bind the chain's key to an identity
read_identity(log_path, pubkey_bytes=...)         # read + verify a log's identity claim
verify_domain_binding(domain, pubkey_b64, ...)    # check the domain vouches via .well-known
verify_dns_binding(domain, pubkey_b64, ...)       # check the domain vouches via DNS TXT
instrument(recorder, tools)                        # make a dict/list of tools self-signing
record_tool_calls(recorder, tool_calls, executor)  # sign a turn of OpenAI/Anthropic/MCP tool calls
normalize_tool_call(call)                          # -> (id, name, args) from any tool-call shape
ProofChainError                                   # raised on any resolution/verification failure
```

## What this doesn't do

`agentproof` proves that a specific key signed a specific sequence of events,
and that the sequence hasn't been altered since. It does **not** verify that the
*content* of an event is true — if an agent lies about what a tool call returned
and then signs that lie, the signature is still valid. Signing happens at the
point your code calls `sign_event`, so the honesty guarantee is only as strong
as what you choose to log, and when.

## Anchoring — immutable even to you

`verify_log` makes a log tamper-evident to anyone *without* the signing key. But
you hold the key and the log is a local file, so you could regenerate the whole
chain with different content and re-sign it — and `verify_log` would still pass.
So on its own, the chain is not immutable to *you*, which is often exactly the
party an audit needs to bind.

**Anchoring** closes that gap. Periodically mint a checkpoint of the current head
and publish it somewhere append-only you can't later alter — a transparency log,
a dated public page, a counterparty's inbox, a periodically-published Merkle
root. Later, anyone can prove the log still matches that published checkpoint.

```python
from agentproof import make_anchor, verify_against_anchor

# after signing some events:
anchor = make_anchor("agent.log", label="2026-12-14T11:00Z")
# -> {"log_head_hash": "...", "entry_count": 42, "anchored_at": "...", ...}
# PUBLISH `anchor` to an append-only external surface. That publication is what
# makes the first 42 entries immutable — not this library.

# later, anyone (even without your private key) can check it:
ok, msg = verify_against_anchor("agent.log", anchor, pubkey_bytes=pub)
# False if any entry at or before the anchor was rewritten, re-signed, or removed
```

No blockchain or coin is involved — an anchor is a tiny JSON record. Its strength
comes entirely from where you publish it.

## Boundary capture — prove what actually happened

`sign_event` signs whatever dict you hand it, so a plain log proves the agent's
*self-report*. The `Recorder` signs at the **boundary** instead — the real tool
call and its real result — committing to each artifact's actual bytes, so the
proof binds to what happened rather than to a description of it.

```python
from agentproof import Recorder, verify_artifact

rec = Recorder(log_path="agent.log", signing_key=key)   # intents=True also signs the start of each call

@rec.record()                                      # works on async functions and generators too
def charge_card(amount, to):
    ...

rec.record_file_mutation("report.csv", write_report)   # SHA-256 before AND after
rec.record_command(["pytest", "-q"])                   # argv, exit code, real stdout/stderr hash
entry = rec.record_http("GET", url, resp.status, resp.content)  # real response-body hash
```

A third party who holds an artifact can confirm it is the one recorded. The entry
is checked against the public key first, and the answer names the role that
matched, so a file's old contents cannot pass as its new ones:

```python
m = verify_artifact(entry, pubkey_bytes=pub, path="report.csv", role="after")
if m: print(m.role)
```

**What is stored.** Files, command output and HTTP bodies are stored as plain
SHA-256 hashes, so anyone holding the artifact can check it. Call arguments,
results, argv, URLs' query strings and error messages are often short enough to
guess from a plain hash, so they are stored as keyed commitments instead: they
reveal nothing, and you can open one later for an auditor without revealing any
other (`rec.open_commitment`). `private_artifacts=True` does the same for files and
output. No raw values are stored unless you ask for `previews=True`, which redacts
what looks like a secret and can miss some. See [SPEC.md](SPEC.md#10-commitments).

You still only prove what you instrument, and only that these bytes crossed the
boundary.

## Identity — whose key is this?

`verify_log` proves a signature came from *a* key, but not *whose*. Attestation
adds that in two layers.

**1. Signed identity claim (in-chain).** The signer binds its key to a claimed
identity. `read_identity` confirms the claim was signed by that very key:

```python
from agentproof import ProofChain, sign_identity, read_identity

chain = ProofChain("agent.log", signing_key=key)
sign_identity(chain, "acme.com", kind="domain")   # "this key claims to be acme.com"

ok, claim = read_identity("agent.log", pubkey_bytes=pub)   # -> claim["identity"] == "acme.com"
```

A claim alone only proves *who the key says it is* — anyone can claim any domain.

**2. Independent domain binding (out-of-band).** The domain owner vouches for the
key through a channel only they control, so the binding becomes real:

```python
from agentproof import well_known_document, verify_domain_binding, dns_txt_record, verify_dns_binding

# Option A — host this at https://acme.com/.well-known/agentproof.json (TLS proves control):
doc = well_known_document([pub_b64], identity="acme.com")
ok, why = verify_domain_binding("acme.com", pub_b64)      # fetches it over HTTPS

# Option B — publish a DNS TXT record (only the domain owner can):
name, value = dns_txt_record("acme.com", pub_b64)         # _agentproof.acme.com  "v=ap1; k=..."
ok, why = verify_dns_binding("acme.com", pub_b64, txt_lookup=my_resolver)
```

The network I/O is injectable, so you can plug in your own resolver/fetcher (or
test entirely offline). Full flow for a verifier: `verify_log` (signatures) →
`read_identity` (who the key claims to be) → `verify_domain_binding` /
`verify_dns_binding` (does that domain actually vouch for the key).

## Auto-instrumentation

Calling `sign_event` by hand at every tool boundary is friction. Two helpers
remove it, and both are framework-agnostic — they operate on plain dicts and
callables, so they work with OpenAI, Anthropic, and MCP without importing any
of those libraries.

Make a whole toolset self-signing in one line:

```python
from agentproof import Recorder, instrument

rec = Recorder(log_path="agent.log", signing_key=key)
tools = instrument(rec, {"read_file": read_file, "charge_card": charge_card})
tools["charge_card"](amount=50, to="acct_9")   # signed automatically, with its real args + result
```

Or sign a model's entire turn of tool calls, whatever shape they come in:

```python
from agentproof import record_tool_calls

# tool_calls is what the model returned — OpenAI {"function":{...}}, Anthropic
# tool_use {"name","input"}, or MCP/plain {"name","arguments"} (mixed is fine).
results = record_tool_calls(rec, tool_calls, executor=run_one_tool)
# each call's real args + result (or error) is signed; `results` is normalized
# [{tool_call_id, name, ok, result|error}] ready to hand back to the model.
```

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

Once installed, the plugin's hooks sign every tool call Claude Code reports to
them: what was about to run, how it ended, which subagent did it, and when the
session started and stopped. The model is not asked to log anything.

```bash
/plugin marketplace add cipherxsniper/agentproof
/plugin install agentproof@agentproof-marketplace
```

Nothing else to install; it needs Python 3.9 or newer on the machine. Logs, the key
and a one-page receipt per session are in `~/.agentproof/claude-code/`. Inputs,
outputs, errors and paths are stored only as keyed commitments. Tool names, ids,
outcomes and times are stored in the clear.

By default the signing key belongs to your own user account, so **an agent running
in that account could read it, rewrite the log or switch the hooks off**.
[SECURITY.md](SECURITY.md#claude-code-plugin-what-each-mode-proves) says what each
mode proves, including a separate signer that keeps the key away from the agent.
Options are listed in the [plugin README](plugins/agentproof/README.md).

To connect only the MCP server:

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
