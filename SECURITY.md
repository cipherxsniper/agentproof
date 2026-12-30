# Security & threat model

AgentProof makes a tamper-evident, independently verifiable record of what an AI
agent did. This document states precisely what it **does** and **does not**
guarantee, so you can decide where to rely on it. Being explicit about the
limits is the point — a proof you misunderstand is worse than none.

## Reporting a vulnerability

Email **security@agentproofchain.com** (or thomas@proofchain.com). Please don't
open a public issue for a security bug until it's fixed. We aim to acknowledge
within a few days.

## What each layer guarantees

| Layer | Guarantee |
|---|---|
| **Ed25519 + SHA-256 hash chain** | A specific key signed this sequence of entries, and none was edited, inserted, reordered, or removed from the start or middle. **Removing the newest entries is not detected** without `expected_head`, `expected_count` or an anchor. Tests: `test_vectors.py`, `test_attack_fuzz.py`. |
| **Boundary capture** (`Recorder`) | Each entry commits to the bytes that crossed a tool boundary (file before/after, command stdout/stderr, HTTP body, arguments, result), taken before the call for inputs. A third party holding the artifact can confirm it is the one recorded, and in which role. Tests: `test_f06_f10_boundaries.py`. |
| **Anchoring** (`make_anchor`) | Given a checkpoint published to an append-only surface the signer does **not** control, history at or before that point cannot be rewritten or cut undetectably — even by the key holder. It says nothing about later entries. Tests: `test_anchor.py`. |
| **Key rotation** (`rotate_key`) | The old key signed a handover naming the new key, and the old log is closed. Rotations made before 0.4 have no such signature: they are reported as an unauthenticated legacy link and fail unless you pass `--allow-legacy-links`. The handover proves the newer key was approved by whoever held the older key AT ROTATION TIME — it does not stop that same key holder from later deleting a real older segment, signing a different one in its place, and handing over to the same newer key again; this is internally consistent and `verify_chain_history` cannot tell on its own. Pin an anchor on a linked older segment (`verify_chain_history(..., anchors={os.path.realpath(path): anchor_dict})`) to close that, same as anchoring a single log. Tests: `test_f02_f17_rotation.py`, `test_f02_rotation_anchor_pin.py`. |
| **Attestation** (`sign_identity` + `verify_domain_binding`/`verify_dns_binding`) | A verifier can confirm which identity (domain) a key belongs to, via a channel only that domain's owner controls (DNS TXT or HTTPS `.well-known`, same host, no redirect to another host or to http). Tests: `test_f13_identity.py`. |

## What it explicitly does NOT guarantee

- **Content truth.** Signing proves a value was recorded, not that it is true.
  If a tool lies about its result and the agent signs that result, the signature
  is valid. Boundary capture narrows this — it binds to the real bytes that
  crossed the boundary you instrument — but it cannot vouch for a tool that
  misreports *within* those bytes.
- **Anything you didn't instrument.** The record covers exactly the events you
  chose to sign. Un-signed actions leave no trace and their absence is not
  proof they didn't happen.
- **Un-anchored immutability.** The private key holder can regenerate and
  re-sign an entire chain. Without an external anchor, `verify_log` passing does
  **not** prove the signer hasn't rewritten their own history. Publish anchors to
  get immutability against the signer.
- **Time.** `signed_at` is the signer's own clock and can be back- or
  forward-dated. Only a published anchor (or an external timestamp authority you
  add) gives a trustworthy "existed before T".
- **Key compromise.** If the private key leaks, an attacker can produce valid
  signatures. Mitigate with key rotation (`rotate_key`, `verify_chain_history`)
  and anchoring (which bounds how far back a compromised key can rewrite without
  detection). A leaked key cannot change history before an anchor.
- **The commitment root.** Commitments are keyed from the signing key. Whoever has the
  signing key can test guesses against every commitment made with it.
- **Identity without a binding.** A bare signature proves a key signed, not whose
  key it is. Only an attested, domain-verified key answers "whose".

## Key handling

- The private signing key never leaves your machine. `verify_log` with
  `pubkey_bytes=` needs only the public key.
- Keys resolve in a fixed order (argument → `AGENTPROOF_SIGNING_KEY` →
  `keyfile=` → `AGENTPROOF_KEYFILE`). A malformed key length is a hard error; no
  placeholder or random key is ever silently substituted.
- Never commit a private key. `agentproof keygen` prints a base64 key for an env var;
  `agentproof keygen --out FILE` writes a keyfile and prints only the public key.

## Log contents & privacy

The `Recorder`, the tool-call adapters and the plugin store no raw arguments, results,
command lines, error messages or URL query strings (`test_f01_secrets.py`,
`test_plugin_hooks.py`). They store:

- **Keyed commitments** for values that may be short or secret. A plain hash of a
  short value can be found by trying values; these cannot be tested without the
  signing key or the one opening key you choose to reveal.
- **Plain SHA-256** for files, command output and HTTP bodies, so that anyone holding
  the artifact can check it. If those could be guessed, use `private_artifacts=True`.
- **In the clear:** tool names, ids, exit codes, sizes, durations, times, file paths
  given to `record_file_mutation`, and a URL's scheme, host and path.

`previews=True` stores shortened raw text after redaction. Redaction is pattern
matching and will miss secrets it does not recognise. What you pass to `sign_event`
directly is stored exactly as given.

## Claude Code plugin: what each mode proves

The hooks run outside the model, so the model does not decide what gets logged. But
they run on the same machine, and by default as the same user.

| | Default | Strict | Separate signer, other user | Any of these + head sent to the notary |
|---|---|---|---|---|
| Signs calls the model never mentions | yes | yes | yes | yes |
| A call that cannot be signed | runs; the gap is shown and recorded | is blocked | per the strict setting | same as the mode it is added to |
| An agent with shell access can read the key | **yes** | **yes** | no | same |
| It can rewrite or cut the log unnoticed | **yes** | **yes** | no | not before the last head the notary received |
| It can switch the hooks off | **yes** | **yes** | **yes** | **yes** |
| It can add false events | **yes** | **yes** | **yes**, but not remove real ones | **yes** |

So:

- **Default and strict** are good evidence against mistakes, forgetfulness and a model
  that misreports. They are not evidence against an agent, or a person, that sets out
  to defeat them from the same account.
- **A separate signer** holds the key in another process and only appends. No request
  returns the key or edits an entry. This helps **only if it runs as a different user**
  whose files the agent cannot read; under the same user it proves no more than the
  default. The hook must hold a token to talk to it, so an agent that takes the token
  can submit false events, but cannot alter or remove earlier ones. The hook checks
  that every answer is signed by the public key you configured.
- **No mode proves completeness.** Hooks can be disabled in settings, and Claude Code
  only reports what it chooses to. After each turn the plugin compares the log with
  Claude Code's own transcript and signs a `gap` for any call that never reached it.
  That catches accidents. An agent could edit the transcript too.
- **A tool call's record is what Claude Code told the hook.** A script started by one
  Bash call can do many things; the log shows one Bash call.
- `PostToolUse` for a background task means it was started, not that it finished.

### Running the separate signer

As another user (on Linux, for example `sudo -u agentproof`; on Windows, a second
account), from a copy of `plugins/agentproof/scripts/` that the agent cannot change:

```bash
python3 agentproof_session.py signer --home /var/lib/agentproof
```

It prints its address and public key and says where it wrote the token. Put the three
values in the plugin's `signer`, `signer_pubkey` and `signer_token` options. Keep it
on 127.0.0.1: the connection is not encrypted. Receipts are written in the signer's
folder, and need that user to read them.

## Cryptography

Ed25519 signatures and SHA-256 hashing. The library uses
[`cryptography`](https://pypi.org/project/cryptography/). The eval tool and the plugin
must work with nothing installed, so `agentproof/_format.py` also has a pure-Python
Ed25519 (RFC 8032). It is tested against the package on random and damaged signatures.
It is **not constant-time**: someone who can measure signing very precisely on the same
machine might learn about the key. Use the package if that is a concern.

New entries sign the exact bytes that are stored (format 2). Older entries are still
verified by their original rule. Every rule is in [SPEC.md](SPEC.md), with test logs in
[test-vectors/](test-vectors/).
