# Changelog

## 0.4.0 (not released)

Existing logs still verify. Things that behave differently:

- New entries use format 2 (`"v": 2`): the stored bytes are what is signed. See SPEC.md.
- The verifier rejects duplicate keys, non-canonical base64, weak public keys, and v1 numbers spelled differently
  from what was signed.
- `Recorder` and the tool-call adapters store keyed commitments (`args_commit`, `result_commit`, ...) instead of plain
  hashes and previews. `plain_hashes=True` and `previews=True` bring those back.
- `verify_artifact` needs `pubkey_bytes=` and returns which role matched.
- `rotate_key` ends the old log with a `key_handover` signed by the old key. Older rotations are reported as an
  unauthenticated legacy link and need `allow_legacy_links=True`.
- `replay_log` fails when a supplied fixture is not used.
- Policies: a predicate that raises is a signed deny, amounts below 0 are refused unless `minimum=` says otherwise, and
  `field_matches` must match the whole value (`field_starts_with` for prefixes).
- `verify_domain_binding` refuses anything that is not a plain host name, redirects to another host, and TXT records
  without `v=ap1`.
- New: `recover_log`, `open_intents`, `agentproof anchor | rotate | recover | intents`, and Claude Code hooks.
