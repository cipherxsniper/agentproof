"""
agentproof.core — cryptographically signed, hash-chained audit logs for
autonomous agents.

Design goals:
  - Every event an agent takes (tool call, decision, self-modification)
    can be signed with an Ed25519 key and appended to a JSONL log.
  - Each entry references the SHA-256 hash of the previous entry, so
    editing, inserting, reordering, or deleting any entry that something
    *later in the file* still refers to breaks the chain and is detectable
    by verify(). This does NOT cover dropping entries off the tail with
    nothing after them to notice — see anchor.py, which exists precisely
    to close that gap.
  - No dependency on any particular agent framework. This module has no
    opinion about what an "event" is; it just signs whatever dict you
    give it.
  - Appends are serialized with an OS file lock and fsync'd, so
    concurrent writers can't race on prev_hash and the entry is durable
    on disk before sign_event() returns.
  - Key material is never silently truncated or padded — a malformed
    key length is a hard error, not a guess.
"""

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

KeyLike = Union[bytes, str, None]
_ED25519_KEY_LEN = 32

# Cross-platform exclusive advisory file lock: fcntl on POSIX, msvcrt on Windows.
# (Previously this module did a bare `import fcntl`, which made it impossible to
# even import agentproof on Windows.)
try:
    import fcntl as _fcntl  # POSIX
    _HAVE_FCNTL = True
except ImportError:  # Windows
    _HAVE_FCNTL = False
    import msvcrt as _msvcrt


def _lock_acquire(lock_file) -> None:
    if _HAVE_FCNTL:
        _fcntl.flock(lock_file, _fcntl.LOCK_EX)
    else:
        lock_file.seek(0)
        _msvcrt.locking(lock_file.fileno(), _msvcrt.LK_LOCK, 1)


def _lock_release(lock_file) -> None:
    if _HAVE_FCNTL:
        _fcntl.flock(lock_file, _fcntl.LOCK_UN)
    else:
        lock_file.seek(0)
        _msvcrt.locking(lock_file.fileno(), _msvcrt.LK_UNLCK, 1)


class ProofChainError(Exception):
    """Raised for configuration errors (e.g. no key available) or log corruption."""


def _canonicalize(obj):
    """
    Round-trip obj through JSON once (no key sorting yet) so every dict key
    is already the plain string a verifier will later read back off disk —
    before the sort-keys pass used to build the signed message. Without
    this, a dict with non-string keys (e.g. ints) sorts by its *original*
    key type at sign time but by *string* at verify time (json.loads always
    hands back string keys), which can reorder object members and change
    the signed bytes even though nothing was tampered with.
    """
    return json.loads(json.dumps(obj, default=str))


def _reject_duplicate_keys(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise ValueError(f"duplicate key {k!r}")
        seen.add(k)
    return dict(pairs)


def _parse_strict_object(text: str):
    """
    Parse one JSON object strictly: reject duplicate keys at any nesting
    level (different JSON readers resolve duplicates differently — first vs.
    last wins — so the mere presence of one makes a line untrustworthy
    regardless of which value this parser happens to pick), and require the
    top-level value to actually be an object, not e.g. a bare list or string.
    Raises json.JSONDecodeError for malformed JSON, or ValueError for a
    duplicate key / wrong top-level type.
    """
    parsed = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(parsed, dict):
        raise ValueError(f"not a JSON object (got {type(parsed).__name__})")
    return parsed


def _public_key_bytes(pub: Ed25519PublicKey) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return pub.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def _require_key_len(raw: bytes, source: str) -> bytes:
    if len(raw) != _ED25519_KEY_LEN:
        raise ProofChainError(
            f"key from {source} is {len(raw)} bytes, expected exactly "
            f"{_ED25519_KEY_LEN} for Ed25519. Refusing to truncate or pad "
            f"— check that the key material wasn't corrupted or copied "
            f"partially."
        )
    return raw


def _load_signer(
    signing_key: KeyLike = None,
    keyfile: Optional[Union[str, Path]] = None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
) -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """
    Resolve a private signing key from, in order of precedence:
      1. `signing_key` passed directly (raw 32 bytes, or a base64 string)
      2. `env_var` (base64-encoded 32-byte key)
      3. `keyfile` passed directly (path to a JSON file with a "secret"
         field, or a raw JSON array of ints — matches the original
         omega_proof.py format for backward compatibility)
      4. `keyfile_env_var` (path to the same kind of JSON file)

    Raises ProofChainError if none of these resolve to a usable key, or
    if a resolved key is not exactly 32 bytes.
    No placeholder or randomly-generated key is ever silently substituted.
    """
    raw: Optional[bytes] = None

    if signing_key is not None:
        raw = _coerce_key_bytes(signing_key)

    if raw is None:
        b64 = os.environ.get(env_var)
        if b64:
            raw = _require_key_len(base64.b64decode(b64), f"env var {env_var}")

    if raw is None:
        path = keyfile or os.environ.get(keyfile_env_var)
        if path:
            data = json.loads(Path(path).expanduser().read_text())
            candidate = bytes(data["secret"]) if isinstance(data, dict) else bytes(data)
            raw = _require_key_len(candidate, f"keyfile {path}")

    if raw is None:
        raise ProofChainError(
            f"No signing key found. Pass signing_key=, set {env_var} "
            f"(base64), or set {keyfile_env_var} (path to a JSON keyfile). "
            f"No placeholder key will be used."
        )

    priv = Ed25519PrivateKey.from_private_bytes(raw)
    return priv, priv.public_key()


def _coerce_key_bytes(signing_key: Union[bytes, str]) -> bytes:
    if isinstance(signing_key, bytes):
        return _require_key_len(signing_key, "signing_key (bytes)")
    if isinstance(signing_key, str):
        return _require_key_len(base64.b64decode(signing_key), "signing_key (str)")
    raise ProofChainError("signing_key must be bytes or a base64-encoded str")


def generate_key() -> Tuple[bytes, str]:
    """
    Generate a fresh Ed25519 private key.
    Returns (raw_32_bytes, base64_str) — store the base64 string in
    AGENTPROOF_SIGNING_KEY or a keyfile; never commit it to source control.
    """
    priv = Ed25519PrivateKey.generate()
    raw = priv.private_bytes_raw() if hasattr(priv, "private_bytes_raw") else _private_bytes_fallback(priv)
    return raw, base64.b64encode(raw).decode()


def _private_bytes_fallback(priv: Ed25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _lock_path(log_path: Path) -> Path:
    return log_path.with_name(log_path.name + ".lock")


def _last_line_text(log_path: Path) -> str:
    """
    Return the last non-empty line of log_path WITHOUT reading the whole file,
    by seeking to the end and scanning backwards a block at a time. This keeps
    append O(1) in the size of the log instead of O(n) (which made a long-lived
    agent's log cost O(n^2) overall).
    """
    with open(log_path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        if pos == 0:
            return ""
        block = 4096
        buf = b""
        while pos > 0:
            step = min(block, pos)
            pos -= step
            f.seek(pos)
            buf = f.read(step) + buf
            stripped = buf.rstrip(b"\r\n")
            nl = stripped.rfind(b"\n")
            if nl != -1:
                return stripped[nl + 1:].decode("utf-8", "strict")
        return buf.rstrip(b"\r\n").decode("utf-8", "strict")


def _read_last_entry_hash(log_path: Path) -> str:
    """
    Return the entry_hash of the last complete line in log_path, or
    "genesis" if the log doesn't exist or is empty.
    Raises ProofChainError if the last line exists but isn't valid JSON
    with an entry_hash — i.e. a partial write from a crash mid-append —
    rather than silently treating a corrupt tail as if it weren't there.
    """
    if not log_path.exists() or log_path.stat().st_size == 0:
        return "genesis"
    last_line = _last_line_text(log_path).strip()
    if not last_line:
        return "genesis"
    try:
        parsed = _parse_strict_object(last_line)
        return parsed["entry_hash"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        raise ProofChainError(
            f"log {log_path} has a corrupt or incomplete final line "
            f"(likely a partial write from a crash mid-append): {e}. "
            f"Manual recovery required — do not append blindly on top "
            f"of this without inspecting the tail."
        )


# Kept for backward compatibility with any external callers.
def _prev_hash(log_path: Path) -> str:
    return _read_last_entry_hash(log_path)


class ProofChain:
    """
    Convenience wrapper around sign_event/verify_log bound to a single
    log file and key configuration. Optional — the module-level functions
    work standalone if you prefer not to instantiate a class.
    """

    def __init__(
        self,
        log_path: Union[str, Path],
        signing_key: KeyLike = None,
        keyfile: Optional[Union[str, Path]] = None,
        env_var: str = "AGENTPROOF_SIGNING_KEY",
        keyfile_env_var: str = "AGENTPROOF_KEYFILE",
    ):
        self.log_path = Path(log_path).expanduser()
        self._signing_key = signing_key
        self._keyfile = keyfile
        self._env_var = env_var
        self._keyfile_env_var = keyfile_env_var

    def _signer(self):
        return _load_signer(
            self._signing_key, self._keyfile, self._env_var, self._keyfile_env_var
        )

    def sign_event(self, event_type: str, data: dict) -> dict:
        return sign_event(
            self.log_path,
            event_type,
            data,
            signing_key=self._signing_key,
            keyfile=self._keyfile,
            env_var=self._env_var,
            keyfile_env_var=self._keyfile_env_var,
        )

    def verify(self, pubkey_bytes: Optional[bytes] = None) -> Tuple[bool, str]:
        return verify_log(
            self.log_path,
            pubkey_bytes=pubkey_bytes,
            signing_key=self._signing_key,
            keyfile=self._keyfile,
            env_var=self._env_var,
            keyfile_env_var=self._keyfile_env_var,
        )


def sign_event(
    log_path: Union[str, Path],
    event_type: str,
    data: dict,
    signing_key: KeyLike = None,
    keyfile: Optional[Union[str, Path]] = None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
) -> dict:
    """
    Sign one event and append it to the hash-chained JSONL log at
    log_path. Returns the full entry that was written.

    The read-prev-hash + sign + append is done under an exclusive OS
    file lock on a sibling `.lock` file, and the write is flushed and
    fsync'd before the lock is released — so concurrent callers can't
    race on prev_hash (which would silently fork the chain), and a
    completed call means the entry is durably on disk, not just in a
    page cache.
    """
    priv, _ = _load_signer(signing_key, keyfile, env_var, keyfile_env_var)
    log_path = Path(log_path).expanduser()
    log_path.parent.mkdir(parents=True, exist_ok=True)

    lock_path = _lock_path(log_path)
    with open(lock_path, "w") as lockf:
        _lock_acquire(lockf)
        try:
            entry = _canonicalize({
                "type": event_type,
                "data": data,
                "prev_hash": _read_last_entry_hash(log_path),
                "signed_at": datetime.now(timezone.utc).isoformat(),
            })
            msg = json.dumps(entry, sort_keys=True, default=str).encode()
            sig = base64.b64encode(priv.sign(msg)).decode()
            entry_hash = hashlib.sha256(msg + sig.encode()).hexdigest()
            entry["signature"] = sig
            entry["entry_hash"] = entry_hash

            with open(log_path, "a") as f:
                f.write(json.dumps(entry, default=str) + "\n")
                f.flush()
                os.fsync(f.fileno())

            return entry
        finally:
            _lock_release(lockf)


def verify_log(
    log_path: Union[str, Path],
    pubkey_bytes: Optional[bytes] = None,
    signing_key: KeyLike = None,
    keyfile: Optional[Union[str, Path]] = None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
) -> Tuple[bool, str]:
    """
    Walk the full chain in log_path, re-verifying every hash link and
    every signature. Returns (True, "<n> entries verified, chain intact")
    on success, or (False, "<reason>") on the first failure found.

    If pubkey_bytes is not given, the public key is derived from whatever
    private key resolves via signing_key/keyfile/env vars. For
    third-party verification (someone checking your log without your
    private key), pass the public key bytes explicitly instead.
    """
    log_path = Path(log_path).expanduser()
    if not log_path.exists():
        return False, "log does not exist"
    if pubkey_bytes is None:
        _, pub = _load_signer(signing_key, keyfile, env_var, keyfile_env_var)
    else:
        pub = Ed25519PublicKey.from_public_bytes(pubkey_bytes)

    # Stream the log line-by-line instead of loading it all into memory, so
    # verifying a long-lived agent's log stays O(1) in memory.
    expected_prev = "genesis"
    count = 0
    with open(log_path, "r") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            i = count
            try:
                entry = json.loads(line, object_pairs_hook=_reject_duplicate_keys)
            except json.JSONDecodeError:
                return False, f"entry {i} is not valid JSON — corrupt or partial write"
            except ValueError as e:
                return False, f"entry {i} contains duplicate JSON keys ({e}) — rejected as ambiguous, possibly tampered"

            if not isinstance(entry, dict):
                return False, f"entry {i} is not a JSON object (got {type(entry).__name__}) — rejected"

            if entry.get("prev_hash") != expected_prev:
                return False, f"chain broken at entry {i}: prev_hash mismatch"

            sig_b64 = entry.get("signature")
            entry_hash = entry.get("entry_hash")
            if sig_b64 is None or entry_hash is None:
                return False, f"entry {i} missing signature or entry_hash"

            check_entry = {k: v for k, v in entry.items() if k not in ("signature", "entry_hash")}
            msg = json.dumps(check_entry, sort_keys=True, default=str).encode()

            recomputed_hash = hashlib.sha256(msg + sig_b64.encode()).hexdigest()
            if recomputed_hash != entry_hash:
                return False, f"entry_hash mismatch at entry {i} — log tampered"

            try:
                pub.verify(base64.b64decode(sig_b64), msg)
            except InvalidSignature:
                return False, f"invalid signature at entry {i} — forged or corrupted"

            expected_prev = entry_hash
            count += 1

    if count == 0:
        return False, "log is empty"
    return True, f"{count} entries verified, chain intact"


def export_public_key(
    signing_key: KeyLike = None,
    keyfile: Optional[Union[str, Path]] = None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
) -> str:
    """
    Return the base64-encoded public key for the resolved signing key,
    so it can be published/shared for third-party verification without
    exposing the private key.
    """
    _, pub = _load_signer(signing_key, keyfile, env_var, keyfile_env_var)
    from cryptography.hazmat.primitives import serialization

    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode()


def rotate_key(
    old_log_path,
    new_log_path,
    new_signing_key,
    old_signing_key=None,
    old_keyfile=None,
    old_env_var="AGENTPROOF_SIGNING_KEY",
    old_keyfile_env_var="AGENTPROOF_KEYFILE",
):
    """
    Retire old_log_path (signed under the old key) and start a fresh
    chain segment at new_log_path signed under new_signing_key.

    Old entries are NOT re-signed and remain valid under the old public
    key forever -- rotation does not rewrite history. The new segment's
    first entry records the old segment's final entry_hash and public
    key, PLUS a signature made with the OLD private key authorizing the
    new key as its successor -- so a verifier walking full history can
    confirm the old key itself vouched for this specific transition,
    not just that the new segment's author claims it did.

    Raises ProofChainError if old_log_path doesn't exist/is empty, or
    if new_log_path already exists.
    """
    old_log_path = Path(old_log_path).expanduser()
    new_log_path = Path(new_log_path).expanduser()

    if not old_log_path.exists() or old_log_path.stat().st_size == 0:
        raise ProofChainError(f"old log {old_log_path} does not exist or is empty -- nothing to rotate from")
    if new_log_path.exists():
        raise ProofChainError(f"new log {new_log_path} already exists -- rotate_key will not overwrite or append to an existing log")

    old_final_hash = _read_last_entry_hash(old_log_path)
    if old_final_hash == "genesis":
        raise ProofChainError(f"old log {old_log_path} has no valid entries to rotate from")

    old_priv, old_pub = _load_signer(old_signing_key, old_keyfile, old_env_var, old_keyfile_env_var)
    old_pub_b64 = base64.b64encode(_public_key_bytes(old_pub)).decode()

    new_priv = Ed25519PrivateKey.from_private_bytes(_coerce_key_bytes(new_signing_key))
    new_pub_b64 = base64.b64encode(_public_key_bytes(new_priv.public_key())).decode()

    auth_msg = json.dumps(
        {
            "action": "authorize_successor",
            "prev_chain_final_hash": old_final_hash,
            "new_pubkey": new_pub_b64,
        },
        sort_keys=True,
    ).encode()
    authorization = base64.b64encode(old_priv.sign(auth_msg)).decode()

    entry = sign_event(
        new_log_path,
        "key_rotation",
        {
            "prev_chain_log": str(old_log_path),
            "prev_chain_final_hash": old_final_hash,
            "prev_chain_pubkey": old_pub_b64,
            "prev_chain_authorization": authorization,
        },
        signing_key=new_signing_key,
    )
    return entry


UNAUTHENTICATED_ROTATION_MARKER = "UNAUTHENTICATED ROTATION LINK"


def verify_chain_history(
    log_path,
    pubkey_bytes=None,
    signing_key=None,
    keyfile=None,
    env_var="AGENTPROOF_SIGNING_KEY",
    keyfile_env_var="AGENTPROOF_KEYFILE",
    anchors=None,
    allow_unauthenticated_rotation=False,
):
    """
    Like verify_log, but if the log's first entry is a "key_rotation"
    event linking back to a prior segment, recursively verifies that
    prior segment too (under ITS recorded public key), and confirms
    the linkage itself is genuine:
      - the prior segment's actual final entry_hash must match what this
        segment's rotation entry claims;
      - the rotation must carry a signature made with the OLD key itself
        authorizing this specific new key as its successor -- without
        this, a segment's author could self-declare an arbitrary
        "predecessor" (a different log, under a different key) and this
        function would happily walk and confirm that fabrication, since
        nothing tied it to a key anyone actually trusts.

    That authorization still does not stop the *current* key holder from
    deleting a real prior segment, re-signing a different one under the
    same old key, and re-rotating -- the result is internally consistent
    either way. Closing that residual gap requires an externally
    published commitment to the real segment's head. Pass `anchors`
    (a dict of {str(log_path): anchor_dict}, anchor_dict from
    make_anchor()) to pin expected heads for the current segment and/or
    any linked prior ones; a pinned segment that doesn't match is
    rejected even if the chain is otherwise self-consistent.

    Rotation entries written before this authorization requirement
    existed (no `prev_chain_authorization` field -- e.g. logs produced by
    agentproof <= 0.3.0) are REJECTED BY DEFAULT, not silently downgraded
    to trusting the self-declared link. To verify one anyway, either:
      - pass `allow_unauthenticated_rotation=True`, or
      - pin an anchor (via `anchors=`) that covers the linked prior
        segment, which gives independent proof of its head instead of
        relying on the missing self-declared authorization.
    Either way, a successful result says so explicitly: the returned
    message contains "UNAUTHENTICATED ROTATION LINK" so a caller can't
    mistake this for a fully authenticated chain by only checking the
    boolean.

    Returns (True, "<n> entries verified, chain intact (<k> segments)")
    on full success, or (False, "<reason>") on the first failure --
    in this segment or any linked prior one.
    """
    log_path = Path(log_path).expanduser()
    if pubkey_bytes is None:
        _, pub_obj = _load_signer(signing_key, keyfile, env_var, keyfile_env_var)
        cur_pub_bytes = _public_key_bytes(pub_obj)
    else:
        cur_pub_bytes = pubkey_bytes

    ok, msg = verify_log(log_path, pubkey_bytes=cur_pub_bytes)
    if not ok:
        return False, msg

    if anchors:
        pin = anchors.get(str(log_path))
        if pin is not None:
            from .anchor import verify_against_anchor

            pin_ok, pin_msg = verify_against_anchor(log_path, pin, pubkey_bytes=cur_pub_bytes)
            if not pin_ok:
                return False, f"externally pinned anchor rejected {log_path}: {pin_msg}"

    lines = log_path.read_text().strip().splitlines()
    first = json.loads(lines[0])
    total = len(lines)

    if first.get("type") != "key_rotation":
        return True, f"{total} entries verified, chain intact (1 segments)"

    link = first["data"]
    prev_log = Path(link["prev_chain_log"])
    prev_pub_bytes = base64.b64decode(link["prev_chain_pubkey"])
    authorization_b64 = link.get("prev_chain_authorization")
    prev_log_is_pinned = bool(anchors) and anchors.get(str(prev_log)) is not None

    unauth_warning = None
    if authorization_b64:
        auth_msg = json.dumps(
            {
                "action": "authorize_successor",
                "prev_chain_final_hash": link["prev_chain_final_hash"],
                "new_pubkey": base64.b64encode(cur_pub_bytes).decode(),
            },
            sort_keys=True,
        ).encode()
        try:
            Ed25519PublicKey.from_public_bytes(prev_pub_bytes).verify(
                base64.b64decode(authorization_b64), auth_msg
            )
        except InvalidSignature:
            return False, (
                "rotation authorization does not verify under the claimed prior "
                "key -- the new key was never actually authorized by it"
            )
    elif allow_unauthenticated_rotation or prev_log_is_pinned:
        reason = (
            "allow_unauthenticated_rotation=True"
            if allow_unauthenticated_rotation
            else f"a pinned anchor covers {prev_log}"
        )
        unauth_warning = f"{UNAUTHENTICATED_ROTATION_MARKER} to {prev_log} (no prior-key authorization; allowed via {reason})"
    else:
        return False, (
            "rotation entry has no prior-key authorization of the new key -- "
            "refusing to trust a self-declared predecessor segment. Pass "
            "allow_unauthenticated_rotation=True to verify a legacy log "
            "anyway (reported as an unauthenticated link), or supply a "
            "pinned anchor for the prior segment via anchors=."
        )

    if not prev_log.exists():
        return False, f"linked prior segment {prev_log} not found -- cannot verify full history"

    prev_ok, prev_msg = verify_chain_history(
        prev_log,
        pubkey_bytes=prev_pub_bytes,
        anchors=anchors,
        allow_unauthenticated_rotation=allow_unauthenticated_rotation,
    )
    if not prev_ok:
        return False, f"linked prior segment {prev_log} failed verification: {prev_msg}"

    prev_lines = prev_log.read_text().strip().splitlines()
    prev_final_hash = json.loads(prev_lines[-1])["entry_hash"]
    if prev_final_hash != link["prev_chain_final_hash"]:
        return False, (
            f"rotation link mismatch: this segment claims prior final "
            f"hash {link['prev_chain_final_hash']}, but {prev_log}'s "
            f"actual final hash is {prev_final_hash}"
        )

    prev_total_match = re.search(r"(\d+) entries verified", prev_msg)
    prev_segments_match = re.search(r"\((\d+) segments\)", prev_msg)
    prev_total = int(prev_total_match.group(1))
    prev_segments = int(prev_segments_match.group(1)) if prev_segments_match else 1

    warnings = [unauth_warning] if unauth_warning else []
    if UNAUTHENTICATED_ROTATION_MARKER in prev_msg:
        bubbled = prev_msg.split(" -- ", 1)
        if len(bubbled) == 2:
            warnings.append(bubbled[1])

    base_msg = f"{total + prev_total} entries verified, chain intact ({1 + prev_segments} segments)"
    if warnings:
        return True, base_msg + " -- " + "; ".join(warnings)
    return True, base_msg
