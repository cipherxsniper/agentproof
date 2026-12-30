"""
agentproof.core: cryptographically signed, hash-chained audit logs for autonomous agents.

  - Every event an agent takes (tool call, decision, self-modification) can be signed with an Ed25519 key
    and appended to a JSONL log.
  - Each entry carries the SHA-256 hash of the entry before it, so an edited, inserted, reordered or
    removed entry breaks the chain, with ONE exception: cutting entries off the END leaves a shorter log
    that is still valid. A log cannot reveal that by itself. Compare it with a head or count you got from
    somewhere else: verify_log(expected_head=..., expected_count=...) or an anchor (agentproof.anchor).
  - Appends are serialized with an OS file lock and fsync'd, so concurrent writers cannot fork the chain
    and an entry is on disk before sign_event() returns.
  - Key material is never silently truncated or padded.

The format itself (signed bytes, parsing, verification, locking) lives in agentproof/_format.py and is
written down in SPEC.md.
"""

import base64
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional, Tuple, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import _format as F

KeyLike = Union[bytes, str, None]
_ED25519_KEY_LEN = 32


class ProofChainError(Exception):
    """Raised for configuration errors (e.g. no key available) or log corruption."""


def _require_key_len(raw: bytes, source: str) -> bytes:
    if len(raw) != _ED25519_KEY_LEN:
        raise ProofChainError(
            f"key from {source} is {len(raw)} bytes, expected exactly "
            f"{_ED25519_KEY_LEN} for Ed25519. Refusing to truncate or pad "
            f"— check that the key material wasn't corrupted or copied "
            f"partially."
        )
    return raw


def _decode_key(text: str, source: str) -> bytes:
    try:
        return base64.b64decode(text.strip(), validate=True)
    except ValueError:
        raise ProofChainError(f"key from {source} is not valid base64") from None


def _read_keyfile(path) -> bytes:
    """A JSON list of 32 byte values, or {"secret": [...]}. Errors never repeat the file's content."""
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
        secret = data["secret"] if isinstance(data, dict) else data
        # bytes(32) would be 32 ZERO bytes, so a bare number must not get through here.
        if not isinstance(secret, list) or not all(type(b) is int and 0 <= b < 256 for b in secret):
            raise TypeError
        return bytes(secret)
    except OSError as e:
        raise ProofChainError(f"keyfile {path} cannot be read ({type(e).__name__})") from None
    except (ValueError, KeyError, TypeError):
        raise ProofChainError(f'keyfile {path} must be a JSON list of 32 byte values or {{"secret": [...]}}') from None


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
            raw = _require_key_len(_decode_key(b64, f"env var {env_var}"), f"env var {env_var}")

    if raw is None:
        path = keyfile or os.environ.get(keyfile_env_var)
        if path:
            raw = _require_key_len(_read_keyfile(path), f"keyfile {path}")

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
        return _require_key_len(_decode_key(signing_key, "signing_key (str)"), "signing_key (str)")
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

    def verify(self, pubkey_bytes: Optional[bytes] = None, expected_head: Optional[str] = None,
               expected_count: Optional[int] = None) -> Tuple[bool, str]:
        return verify_log(
            self.log_path,
            pubkey_bytes=pubkey_bytes,
            expected_head=expected_head,
            expected_count=expected_count,
            signing_key=self._signing_key,
            keyfile=self._keyfile,
            env_var=self._env_var,
            keyfile_env_var=self._keyfile_env_var,
        )


def _seed(*key_args) -> bytes:
    priv, _ = _load_signer(*key_args)
    return priv.private_bytes_raw() if hasattr(priv, "private_bytes_raw") else _private_bytes_fallback(priv)


def _raw_pub(pub: Ed25519PublicKey) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def _resolve_pub(pubkey_bytes, *key_args) -> bytes:
    return _raw_pub(_load_signer(*key_args)[1]) if pubkey_bytes is None else pubkey_bytes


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
    Sign one event and append it to the hash-chained JSONL log at log_path. Returns the entry exactly as
    a reader will see it (so {2: "a"} comes back as {"2": "a"}).

    The entry is written in format version 2: the version is inside the signed bytes, and the bytes that
    are signed are the bytes on disk. Data that could not be read back the same way (NaN, Infinity, keys
    that collide once written as JSON) raises ProofChainError and nothing is written.

    Reading the previous hash, signing and appending happen under an exclusive file lock on a sibling
    `.lock` file, and the write is fsync'd before the lock is released. If the write fails part-way, the
    log is put back to its previous length.
    """
    seed = _seed(signing_key, keyfile, env_var, keyfile_env_var)
    log_path = Path(log_path).expanduser()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        return F.append(log_path, seed, event_type, data)
    except F.FormatError as e:
        raise ProofChainError(str(e)) from None


def _summary(rep: "F.Report", compared: bool) -> str:
    msg = f"{rep.count} entries verified, chain intact; head {rep.head}"
    if rep.handover:
        msg += f"; closed, handed over to key {base64.b64encode(rep.handover).decode()}"
    elif not compared:
        msg += " (nothing to compare the head with, so removal of the newest entries cannot be ruled out)"
    return msg


def _check_expected(rep: "F.Report", expected_head, expected_count) -> Optional[str]:
    if expected_count is not None:
        if type(expected_count) is not int or expected_count < 1:
            return "expected_count must be a whole number of at least 1"
        if rep.count != expected_count:
            return f"expected {expected_count} entries but the log has {rep.count}: entries were removed or added"
    if expected_head is not None:
        if not F.is_hash(expected_head):
            return "expected_head must be a 64-character lowercase hex entry_hash"
        if rep.head != expected_head:
            return f"expected head {expected_head} but the log ends at {rep.head}: entries were removed or added"
    return None


def verify_log(
    log_path: Union[str, Path],
    pubkey_bytes: Optional[bytes] = None,
    signing_key: KeyLike = None,
    keyfile: Optional[Union[str, Path]] = None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
    expected_head: Optional[str] = None,
    expected_count: Optional[int] = None,
) -> Tuple[bool, str]:
    """
    Walk the full chain in log_path, re-verifying every hash link and every signature. Returns
    (True, "<n> entries verified, chain intact; ...") or (False, "<reason>") on the first failure.
    Whatever the file contains, this returns; it does not raise.

    A log with its newest entries cut off is still a valid, shorter log. To catch that, pass the
    entry_hash and/or the number of entries you expect the log to END at (expected_head, expected_count).
    To check a log that may have grown since, use verify_against_anchor.

    If pubkey_bytes is not given, the public key is derived from whatever private key resolves via
    signing_key/keyfile/env vars. To check someone else's log, pass their public key.
    """
    pub = _resolve_pub(pubkey_bytes, signing_key, keyfile, env_var, keyfile_env_var)
    rep = F.scan(Path(log_path).expanduser(), pub)
    if not rep.ok:
        return False, rep.reason
    problem = _check_expected(rep, expected_head, expected_count)
    if problem:
        return False, problem
    return True, _summary(rep, expected_head is not None or expected_count is not None)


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
    return base64.b64encode(_raw_pub(pub)).decode()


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
    Close old_log_path and start a new segment at new_log_path under new_signing_key.

    Both keys take part, which is what makes the link trustworthy:
      1. Under the old log's lock, the old log is verified against the OLD key. Then the OLD key signs a
         final `key_handover` entry naming the NEW public key. Nothing can be appended after it.
      2. The NEW key signs `key_rotation` as the first entry of the new log, naming the old log's file
         name, entry count, public key and final hash (the hash of that handover).

    Old entries are not re-signed; they stay valid under the old public key.

    If the process dies between the two steps, call this again with the SAME new key to finish.
    Returns the key_rotation entry. Raises ProofChainError, leaving both files alone, if the old log is
    missing, empty, broken, closed for another key, or was not signed by the old key, or if the new log
    already exists.
    """
    old_log_path = Path(old_log_path).expanduser()
    new_log_path = Path(new_log_path).expanduser()

    if not old_log_path.exists() or old_log_path.stat().st_size == 0:
        raise ProofChainError(f"old log {old_log_path} does not exist or is empty -- nothing to rotate from")

    old_seed = _seed(old_signing_key, old_keyfile, old_env_var, old_keyfile_env_var)
    new_seed = _seed(new_signing_key)
    old_pub, new_pub = F.ed_pub(old_seed), F.ed_pub(new_seed)
    if old_pub == new_pub:
        raise ProofChainError("the new key is the same as the old key")
    new_log_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        with F.lock_for(old_log_path), F.lock_for(new_log_path):
            if new_log_path.exists():
                raise ProofChainError(f"new log {new_log_path} already exists -- rotate_key will not overwrite or append to an existing log")
            rep = F.scan(old_log_path, old_pub)
            if not rep.ok:
                raise ProofChainError(f"old log {old_log_path} does not verify under the old key, so it cannot be handed over: {rep.reason}")
            if rep.handover is None:
                F.append_locked(old_log_path, old_seed, F.HANDOVER, {
                    "old_pubkey": base64.b64encode(old_pub).decode(),
                    "new_pubkey": base64.b64encode(new_pub).decode()})
                rep = F.scan(old_log_path, old_pub)
            if rep.handover != new_pub:
                raise ProofChainError(f"old log {old_log_path} was already closed by a handover to a different key")
            return F.append_locked(new_log_path, new_seed, F.ROTATION, {
                "prev_chain_log": old_log_path.name,
                "prev_chain_entries": rep.count,
                "prev_chain_final_hash": rep.head,
                "prev_chain_pubkey": base64.b64encode(old_pub).decode()})
    except F.FormatError as e:
        raise ProofChainError(str(e)) from None


MAX_SEGMENTS = 10000


def _segment_name(value) -> Optional[str]:
    """
    The bare file name a rotation entry points at. Old entries stored a full path; only its last part is
    ever used, because an untrusted log must not choose which file on this machine gets opened.
    """
    if not isinstance(value, str):
        return None
    name = re.split(r"[/\\]", value)[-1]
    return None if name in ("", ".", "..") or re.search(r'[:\x00-\x1f<>"|?*]', name) else name


def verify_chain_history(
    log_path,
    pubkey_bytes=None,
    signing_key=None,
    keyfile=None,
    env_var="AGENTPROOF_SIGNING_KEY",
    keyfile_env_var="AGENTPROOF_KEYFILE",
    segment_dirs: Optional[Iterable[Union[str, Path]]] = None,
    allow_legacy_links: bool = False,
    expected_head: Optional[str] = None,
):
    """
    Verify log_path and every earlier segment it was rotated from. pubkey_bytes is the key of the NEWEST
    segment. For each link, the older segment must verify under its own key, end at exactly the hash the
    newer one names, and END WITH A HANDOVER SIGNED BY THE OLD KEY naming the newer key.

    Rotations made before format version 2 have no such handover: anyone could have written that link
    about anyone's log. They are reported as "unauthenticated legacy link" and the result is False,
    unless allow_legacy_links=True, in which case the message still says so.

    Earlier segments are looked up by file name only, in log_path's own folder or in segment_dirs.
    """
    path = Path(log_path).expanduser()
    pub = _resolve_pub(pubkey_bytes, signing_key, keyfile, env_var, keyfile_env_var)
    dirs = [Path(d).expanduser() for d in (segment_dirs if segment_dirs is not None else [path.parent])]
    total = segments = legacy = 0
    seen, newer = set(), None                 # newer = (public key, link data, version) of the segment after this one

    while True:
        real = os.path.realpath(path)
        if real in seen or segments >= MAX_SEGMENTS:
            return False, f"rotation links form a cycle at {path.name}"
        seen.add(real)
        first = []
        rep = F.scan(path, pub, lambda i, x: first.append(x) if i == 0 else None)
        if not rep.ok:
            return False, rep.reason if newer is None else f"linked prior segment {path.name} failed verification: {rep.reason}"
        if newer is None:
            problem = _check_expected(rep, expected_head, None)
            if problem:
                return False, problem
        else:
            newer_pub, link, version = newer
            if rep.head != link.get("prev_chain_final_hash"):
                return False, (f"rotation link mismatch: the newer segment claims prior final hash "
                               f"{link.get('prev_chain_final_hash')}, but {path.name} ends at {rep.head}")
            if version >= 2 and link.get("prev_chain_entries") != rep.count:
                return False, f"rotation link mismatch: entry count of {path.name} differs from the link"
            if rep.handover != newer_pub:
                if version >= 2 or rep.handover is not None:
                    return False, f"the key that signed {path.name} did not approve the key that claims to continue it"
                legacy += 1
        total, segments = total + rep.count, segments + 1

        if first[0].entry.get("type") != F.ROTATION:
            break
        link = first[0].entry.get("data")
        name = _segment_name(link.get("prev_chain_log")) if isinstance(link, dict) else None
        if name is None:
            return False, f"{path.name} has a malformed key_rotation entry"
        try:
            prev_pub = F.check_pubkey(F.b64_strict(link.get("prev_chain_pubkey"), 32, "prev_chain_pubkey"))
        except F.FormatError as e:
            return False, f"{path.name} has a malformed key_rotation entry: {e}"
        found = next((d / name for d in dirs if (d / name).is_file()), None)
        if found is None:
            return False, f"linked prior segment {name} not found -- cannot verify full history (pass segment_dirs)"
        newer, path, pub = (pub, link, first[0].version), found, prev_pub

    msg = f"{total} entries verified, chain intact ({segments} segments)"
    if legacy:
        note = (f"{legacy} unauthenticated legacy link(s): each segment is intact under its own key, but nothing "
                f"proves the older key approved the newer one")
        return allow_legacy_links, f"{msg}, BUT {note}" if allow_legacy_links else f"{note} ({total} entries in {segments} segments)"
    return True, msg


def recover_log(
    log_path,
    signing_key: KeyLike = None,
    keyfile: Optional[Union[str, Path]] = None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
) -> Optional[dict]:
    """
    Repair a log whose final line was torn by a crash mid-write.

    The damaged bytes are first copied to `<log>.damaged-<time>` and fsync'd. Only then is the log cut
    back to its last good entry, and a signed `log_recovered` entry records the size and SHA-256 of what
    was set aside. Returns that entry's data, or None if the log was already healthy.

    Refuses anything that is not a torn final line: damage in the middle, or a complete final entry that
    does not verify, looks like tampering and is left untouched for you to inspect.
    """
    seed = _seed(signing_key, keyfile, env_var, keyfile_env_var)
    log_path = Path(log_path).expanduser()
    try:
        with F.lock_for(log_path):
            rep = F.scan(log_path, F.ed_pub(seed))
            if rep.ok:
                return None
            if not log_path.is_file() or not log_path.stat().st_size:
                raise ProofChainError(f"{log_path}: {rep.reason}")
            with open(log_path, "rb") as f:
                f.seek(rep.good_bytes)
                damaged = f.read()
            torn = b"\n" not in damaged.strip(b" \t\r\n")
            if torn:
                try:
                    F.strict_json(damaged.strip(b" \t\r\n"))
                    torn = False                    # a complete line that fails is not a torn write
                except F.FormatError:
                    pass
            if not torn:
                raise ProofChainError(f"{log_path}: {rep.reason}. This is not a torn final line, so it was left untouched")
            aside = Path(f"{log_path}.damaged-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}")
            with open(aside, "xb") as f:
                f.write(damaged)
                f.flush()
                os.fsync(f.fileno())
            with open(log_path, "r+b") as f:
                f.truncate(rep.good_bytes)
                f.flush()
                os.fsync(f.fileno())
            return F.append_locked(log_path, seed, F.RECOVERED, {
                "damaged_bytes": len(damaged), "damaged_sha256": F.hashlib.sha256(damaged).hexdigest(),
                "preserved_as": aside.name})["data"]
    except F.FormatError as e:
        raise ProofChainError(str(e)) from None
