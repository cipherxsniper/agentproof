"""
agentproof.anchor — external checkpoints ("anchors") that make history
immutable even to the key holder.

Why this exists
---------------
`verify_log` proves a log is internally consistent and signed by a key. But the
signer *holds* that key and the log is just a local file, so the signer can
regenerate the entire chain from genesis with different content and re-sign
every entry — and `verify_log` will still pass. Tamper-evidence therefore only
protects you against parties *without* the key, not against the signer rewriting
their own past.

Anchoring closes that gap. Periodically you take the current chain head
(the last entry's `entry_hash`, plus how many entries precede it) and *publish*
that small record to an append-only surface the signer cannot alter later — a
transparency log, a periodically-published Merkle root, a dated public page,
a counterparty's inbox, anything external and immutable. That published record
is an **anchor**.

Later, `verify_against_anchor` proves the current log still contains that exact
head at that exact position. If the signer rewrote any entry at or before the
anchored point, the hash at that position no longer matches the published
anchor, and verification fails — even though the re-signed chain is internally
valid. The anchor's security comes entirely from where you publish it; this
module just mints the record and checks a log against it.

No blockchain or coin is involved. An anchor is a tiny JSON record.
"""
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple

from .core import ProofChainError, _parse_strict_object, verify_log

ANCHOR_VERSION = 1


def _read_lines(log_path: Path):
    if not log_path.exists() or log_path.stat().st_size == 0:
        return []
    return log_path.read_text().strip().splitlines()


def make_anchor(log_path, label: Optional[str] = None) -> dict:
    """
    Mint an anchor for the current head of `log_path`. PUBLISH the returned
    record to an append-only external surface; that publication — not this
    function — is what makes the anchored history immutable to the signer.

    Returns a JSON-serializable dict:
      {version, log_head_hash, entry_count, anchored_at, label}
    """
    log_path = Path(log_path).expanduser()
    lines = _read_lines(log_path)
    if not lines:
        raise ProofChainError(f"cannot anchor {log_path}: log does not exist or is empty")
    try:
        head = _parse_strict_object(lines[-1])["entry_hash"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        raise ProofChainError(f"cannot anchor {log_path}: last line is not a valid entry ({e})")
    return {
        "version": ANCHOR_VERSION,
        "log_head_hash": head,
        "entry_count": len(lines),
        "anchored_at": datetime.now(timezone.utc).isoformat(),
        "label": label,
    }


def verify_against_anchor(
    log_path,
    anchor: dict,
    pubkey_bytes: Optional[bytes] = None,
    signing_key=None,
    keyfile=None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
) -> Tuple[bool, str]:
    """
    Verify `log_path` against a previously-published `anchor`.

    Two things must hold:
      1. The chain is internally intact and every signature verifies
         (delegates to verify_log).
      2. The log still contains at least `anchor['entry_count']` entries, and
         the entry at that position still has `anchor['log_head_hash']` as its
         entry_hash — i.e. nothing at or before the anchor was rewritten,
         re-signed, or removed.

    Returns (True, msg) if the anchor holds, else (False, reason).
    """
    log_path = Path(log_path).expanduser()
    if not isinstance(anchor, dict) or "log_head_hash" not in anchor or "entry_count" not in anchor:
        return False, "anchor record is malformed (needs log_head_hash and entry_count)"

    ok, msg = verify_log(
        log_path, pubkey_bytes=pubkey_bytes, signing_key=signing_key,
        keyfile=keyfile, env_var=env_var, keyfile_env_var=keyfile_env_var,
    )
    if not ok:
        return False, f"chain invalid: {msg}"

    lines = _read_lines(log_path)
    n = anchor["entry_count"]
    if len(lines) < n:
        return False, (
            f"anchor expects at least {n} entries but the log now has "
            f"{len(lines)} — entries at or before the anchor were removed"
        )
    try:
        anchored_hash = _parse_strict_object(lines[n - 1])["entry_hash"]
    except (json.JSONDecodeError, KeyError, IndexError, ValueError) as e:
        return False, f"could not read entry {n} to check against the anchor ({e})"

    if anchored_hash != anchor["log_head_hash"]:
        return False, (
            f"anchor mismatch at entry {n}: published head "
            f"{anchor['log_head_hash']} does not match the log's current "
            f"{anchored_hash} — history at or before the anchor was rewritten"
        )
    return True, (
        f"anchor holds: entries 1..{n} match the published head "
        f"{anchor['log_head_hash'][:12]}... (log now has {len(lines)} entries)"
    )
