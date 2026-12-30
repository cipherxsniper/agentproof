"""
agentproof.anchor: external checkpoints ("anchors") that make history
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

An anchor is also the way to catch a truncated log: a log with its newest entries
cut off is a valid shorter log, and only something remembered elsewhere shows it.
Entries added after your latest anchor are not covered by it.

No blockchain or coin is involved. An anchor is a tiny JSON record.
"""
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple

from . import _format as F
from .core import ProofChainError, _resolve_pub

ANCHOR_VERSION = 1


def make_anchor(log_path, label: Optional[str] = None, pubkey_bytes: Optional[bytes] = None) -> dict:
    """
    Mint an anchor for the current head of `log_path`. PUBLISH the returned
    record to an append-only external surface; that publication, not this
    function, is what makes the anchored history immutable to the signer.

    The whole hash chain is checked first (and every signature too, if
    pubkey_bytes is given), so a broken log cannot be anchored.

    Returns a JSON-serializable dict:
      {version, log_head_hash, entry_count, anchored_at, label}
    """
    rep = F.scan(Path(log_path).expanduser(), pubkey_bytes)
    if not rep.ok:
        raise ProofChainError(f"cannot anchor {log_path}: {rep.reason}")
    return {
        "version": ANCHOR_VERSION,
        "log_head_hash": rep.head,
        "entry_count": rep.count,
        "anchored_at": datetime.now(timezone.utc).isoformat(),
        "label": label,
    }


def _anchor_problem(anchor) -> Optional[str]:
    if not isinstance(anchor, dict) or "log_head_hash" not in anchor or "entry_count" not in anchor:
        return "needs log_head_hash and entry_count"
    if type(anchor.get("version")) is not int or anchor["version"] != ANCHOR_VERSION:
        return f"unsupported anchor version {ascii(anchor.get('version'))[:20]}"
    if type(anchor["entry_count"]) is not int or anchor["entry_count"] < 1:
        return "entry_count must be a whole number of at least 1"
    if not F.is_hash(anchor["log_head_hash"]):
        return "log_head_hash must be a 64-character lowercase hex hash"
    return None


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
      1. The chain is internally intact and every signature verifies.
      2. The log still contains at least `anchor['entry_count']` entries, and
         the entry at that position still has `anchor['log_head_hash']` as its
         entry_hash, i.e. nothing at or before the anchor was rewritten,
         re-signed, or removed.

    Returns (True, msg) if the anchor holds, else (False, reason).
    """
    problem = _anchor_problem(anchor)
    if problem:
        return False, f"anchor record is malformed ({problem})"
    pub = _resolve_pub(pubkey_bytes, signing_key, keyfile, env_var, keyfile_env_var)
    n, found = anchor["entry_count"], []
    rep = F.scan(Path(log_path).expanduser(), pub, lambda i, x: found.append(x.entry_hash) if i == n - 1 else None)
    if not rep.ok:
        return False, f"chain invalid: {rep.reason}"
    if not found:
        return False, (
            f"anchor expects at least {n} entries but the log now has "
            f"{rep.count}: entries at or before the anchor were removed"
        )
    if found[0] != anchor["log_head_hash"]:
        return False, (
            f"anchor mismatch at entry {n}: published head "
            f"{anchor['log_head_hash']} does not match the log's current "
            f"{found[0]}: history at or before the anchor was rewritten"
        )
    return True, (
        f"anchor holds: entries 1..{n} match the published head "
        f"{anchor['log_head_hash'][:12]}... (log now has {rep.count} entries)"
    )
