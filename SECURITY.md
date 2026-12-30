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
| **Ed25519 + SHA-256 hash chain** | A specific key signed a specific sequence of entries, and no entry has been edited, deleted, inserted, or reordered since — any such change makes `verify_log` fail. |
| **Boundary capture** (`Recorder`) | Each entry commits to a SHA-256 of the *real* bytes that crossed a tool boundary (file before/after, command stdout/stderr, HTTP body). A third party holding the artifact can confirm the agent really saw/produced exactly those bytes. |
| **Anchoring** (`make_anchor`) | Given a checkpoint published to an append-only surface the signer does **not** control, history at or before that point cannot be rewritten undetectably — even by the key holder. |
| **Attestation** (`sign_identity` + `verify_domain_binding`/`verify_dns_binding`) | A verifier can confirm which identity (domain) a key belongs to, via a channel only that domain's owner controls (DNS TXT or HTTPS `.well-known`). |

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
  detection). A leaked key cannot forge *past* anchored state.
- **Identity without a binding.** A bare signature proves a key signed, not whose
  key it is. Only an attested, domain-verified key answers "whose".

## Key handling

- The private signing key never leaves your machine. `verify_log` with
  `pubkey_bytes=` needs only the public key.
- Keys resolve in a fixed order (argument → `AGENTPROOF_SIGNING_KEY` →
  `keyfile=` → `AGENTPROOF_KEYFILE`). A malformed key length is a hard error; no
  placeholder or random key is ever silently substituted.
- Never commit a private key. `generate_key()` prints a base64 key for you to
  store in an env var or keyfile.

## Log contents & privacy

`sign_event` stores exactly what you pass it — don't put secrets in a raw
`sign_event` payload you intend to share.

**`Recorder` stores more than a hash by default — this was previously stated
incorrectly.** `record_call`, `record_file_mutation`, and `record_http` always
write a SHA-256 of the real argument/result/output bytes (so a holder of the
artifact can confirm it independently), but as currently released they ALSO
write up to 200 characters of a plain-text preview of the arguments, result,
and (for file mutations) the returned value — in the clear, in the shared log,
with no way to turn it off. If any of those values can contain a secret
(a password, a token, a key), that secret can end up readable in the log
itself, not just committed to by hash.

Until a release with an opt-out ships: avoid recording calls whose arguments,
results, or file-mutation return values may contain secrets, or copy
`Recorder._preview` out and neuter it in a subclass. Large blobs sent through
`record_file_mutation`/`record_command`/`record_http` are hashed, not
previewed, and are not affected by this.

## Cryptography

Ed25519 signatures and SHA-256 hashing via [`cryptography`](https://pypi.org/project/cryptography/).
No custom crypto primitives are implemented. Logs are serialized canonically
(`json.dumps(sort_keys=True)`, ASCII-escaped) so the signed bytes are stable
across platforms.
