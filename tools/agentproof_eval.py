#!/usr/bin/env python3
"""agentproof_eval.py -- sign your model's eval results so anyone can verify them in one click.

One file, no dependencies (uses the `cryptography` package when installed, otherwise built-in pure-Python Ed25519).

  pip install agentproof-eval   (or download the single file; both work the same)

  python3 agentproof_eval.py sign --claim "My-7B on HumanEval pass@1" --model me/my-7b --field right=118 --field n=164 --file humaneval.jsonl
  python3 agentproof_eval.py verify            check ./exam_chain.jsonl against ./pubkey.txt
  python3 agentproof_eval.py badge me/my-7b    print a model-card badge linking to the browser verifier

Results are stored in the clear, so do not put secrets in a claim, a field or a file name.

Each `sign` appends one entry to exam_chain.jsonl (Ed25519 signature + SHA-256 hash chain) and writes pubkey.txt.
Upload both files to your Hugging Face model repo; https://agentproofchain.com/verify-model/?repo=OWNER/REPO then
checks every entry in the reader's browser. Sign failed runs too: a chain that shows rejected attempts is worth more.

What it proves: these results were signed by this key, in this order, and nothing was changed, inserted, reordered
or removed from before the newest entry afterwards. Dropping the NEWEST entries cannot be seen in the file itself: compare
with your repo's history, or pass verify the --expect-head or --expect-count you remember.
What it does not prove: that the eval was run honestly. Publish your scripts so others can re-run it.
Key: ~/.agentproof/key.json (or AGENTPROOF_KEYFILE / AGENTPROOF_SIGNING_KEY). Never share or upload it.
https://agentproofchain.com  MIT License, (c) 2026 Thomas Lee Harvey
"""
import sys
from pathlib import Path

VERSION = "0.1.2"

# >>> agentproof/_format.py, copied by tools/sync_format.py. Do not edit here.
"""
The AgentProof log format: signing, strict parsing, verification, locking and appending.

Standard library only, on purpose. This one file is the single source of truth for the format. It is also
embedded, byte for byte, in tools/agentproof_eval.py and in the Claude Code plugin, which must work without
installing anything (tools/sync_format.py copies it; a test fails if a copy drifts). The rules implemented
here are written down in SPEC.md, and test-vectors/ holds one example per rule.
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import random
import re
import time
from collections import namedtuple
from datetime import datetime, timezone

FORMAT_VERSION = 2
GENESIS = "genesis"
MAX_DEPTH = 500            # nesting allowed in one entry
MAX_NUMBER_CHARS = 4300    # Python's own limit for reading an integer
HANDOVER, ROTATION, RECOVERED = "key_handover", "key_rotation", "log_recovered"
RESERVED_TYPES = (HANDOVER, ROTATION, RECOVERED)


class FormatError(ValueError):
    """The bytes are not a valid log, key or signature. The message is safe to show."""


# ------------------------------------------------------------------------------------------------ Ed25519
_p = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _p - 2, _p) % _p
_I = pow(2, (_p - 1) // 4, _p)


def _inv(x):
    return pow(x, _p - 2, _p)


def _add(P, Q):
    (X1, Y1, Z1, T1), (X2, Y2, Z2, T2) = P, Q
    A = (Y1 - X1) * (Y2 - X2) % _p
    B = (Y1 + X1) * (Y2 + X2) % _p
    C = T1 * 2 * _d * T2 % _p
    D = Z1 * 2 * Z2 % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)


def _dbl(P):
    X1, Y1, Z1, _ = P
    A, B = X1 * X1 % _p, Y1 * Y1 % _p
    C = 2 * Z1 * Z1 % _p
    H = A + B
    E = H - (X1 + Y1) * (X1 + Y1) % _p
    G = A - B
    F = C + G
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)


def _mul(s, P):
    """s * P with a 4-bit window. Not constant time: see SECURITY.md."""
    table = [(0, 1, 1, 0), P]
    for i in range(2, 16):
        table.append(_add(table[i - 1], P))
    Q = (0, 1, 1, 0)
    for shift in range(((s.bit_length() + 3) // 4) * 4 - 4, -4, -4):
        Q = _dbl(_dbl(_dbl(_dbl(Q))))
        n = (s >> shift) & 15
        if n:
            Q = _add(Q, table[n])
    return Q


def _recover_x(y, sign):
    if y >= _p:
        return None
    x2 = (y * y - 1) * _inv(_d * y * y + 1) % _p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p:
        x = x * _I % _p
    if (x * x - x2) % _p:
        return None
    return _p - x if (x & 1) != sign else x


_gy = 4 * _inv(5) % _p
_gx = _recover_x(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % _p)


def _compress(P):
    zi = _inv(P[2])
    x, y = P[0] * zi % _p, P[1] * zi % _p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _p)


def _expand(sk):
    h = hashlib.sha512(sk).digest()
    a = int.from_bytes(h[:32], "little")
    return (a & ((1 << 254) - 8)) | (1 << 254), h[32:]


def pure_pub(sk):
    return _compress(_mul(_expand(sk)[0], _G))


def pure_sign(sk, m):
    a, prefix = _expand(sk)
    A = _compress(_mul(a, _G))
    r = int.from_bytes(hashlib.sha512(prefix + m).digest(), "little") % _L
    R = _compress(_mul(r, _G))
    h = int.from_bytes(hashlib.sha512(R + A + m).digest(), "little") % _L
    return R + int.to_bytes((r + h * a) % _L, 32, "little")


def pure_verify(pk, m, sig):
    if len(pk) != 32 or len(sig) != 64:
        return False
    A, R = _decompress(pk), _decompress(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if A is None or R is None or s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pk + m).digest(), "little") % _L
    P, Q = _mul(s, _G), _add(R, _mul(h, A))
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


try:
    if os.environ.get("AGENTPROOF_PURE_PYTHON"):
        raise ImportError("pure Python requested")
    from cryptography.exceptions import InvalidSignature as _InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _Priv
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _Pub
    from cryptography.hazmat.primitives.serialization import Encoding as _Enc, PublicFormat as _PubFmt
    BACKEND = "cryptography"

    def ed_pub(sk):
        return _Priv.from_private_bytes(sk).public_key().public_bytes(_Enc.Raw, _PubFmt.Raw)

    def ed_sign(sk, m):
        return _Priv.from_private_bytes(sk).sign(m)

    def ed_verify(pk, m, sig):
        try:
            _Pub.from_public_bytes(pk).verify(sig, m)
            return True
        except (_InvalidSignature, ValueError):
            return False
except ImportError:
    BACKEND = "pure-python"
    ed_pub, ed_sign, ed_verify = pure_pub, pure_sign, pure_verify

# y-coordinates of the eight points of small order. A "signature" under such a key needs no private key.
_SMALL_ORDER_Y = {
    0, 1, _p - 1,
    int.from_bytes(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little"),
    int.from_bytes(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), "little"),
}


def check_pubkey(pk):
    """Return pk if it is a usable Ed25519 public key, else raise FormatError."""
    if not isinstance(pk, (bytes, bytearray)) or len(pk) != 32:
        raise FormatError("public key must be exactly 32 bytes")
    pk = bytes(pk)
    y = int.from_bytes(pk, "little") & ((1 << 255) - 1)
    if y in _SMALL_ORDER_Y:
        raise FormatError("public key is a weak (small-order) point: anyone could sign for it")
    if _decompress(pk) is None:
        raise FormatError("public key is not a valid Ed25519 point")
    return pk


def b64_strict(s, size, what="value"):
    """Decode standard base64, accepting only the one canonical spelling of exactly `size` bytes."""
    try:
        raw = base64.b64decode(s.encode("ascii"), validate=True)
    except (AttributeError, UnicodeError, binascii.Error, ValueError):
        raise FormatError(f"{what} is not valid base64")
    if len(raw) != size or base64.b64encode(raw).decode() != s:
        raise FormatError(f"{what} is not the canonical base64 of exactly {size} bytes")
    return raw


# ------------------------------------------------------------------------------------------------ strict JSON
_STRINGS = re.compile(rb'"[^"\\]*(?:\\.[^"\\]*)*"', re.S)
_BRACKETS = re.compile(rb"[\[\]{}]")


def _check_depth(raw):
    if raw.count(b"[") + raw.count(b"{") <= MAX_DEPTH:
        return
    depth = 0
    for m in _BRACKETS.finditer(_STRINGS.sub(b"", raw)):
        depth += 1 if m.group() in b"[{" else -1
        if depth > MAX_DEPTH:
            raise FormatError(f"nested deeper than {MAX_DEPTH} levels")


def strict_json(raw):
    """
    Parse JSON bytes into (value, oddities). Raises FormatError for anything two parsers could read
    differently: duplicate keys, invalid UTF-8, a BOM, too much nesting, oversized numbers.
    `oddities` lists number tokens that are legal in one format version only.
    """
    odd = []

    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise FormatError(f"duplicate JSON key {ascii(k)[:60]}")
            out[k] = v
        return out

    def integer(tok):
        if len(tok) > MAX_NUMBER_CHARS:
            raise FormatError("number is too long")
        if tok == "-0":
            odd.append(tok)
        return int(tok)

    def real(tok):
        x = float(tok)
        if x in (float("inf"), float("-inf")):
            raise FormatError("number is out of range")
        if repr(x) != tok:
            odd.append(tok)
        return x

    def constant(tok):
        odd.append(tok)
        return float(tok)

    try:
        _check_depth(raw)
        text = raw.decode("utf-8")
        return json.JSONDecoder(object_pairs_hook=pairs, parse_float=real, parse_int=integer,
                                parse_constant=constant).decode(text), odd
    except FormatError:
        raise
    except (ValueError, RecursionError):
        raise FormatError("not valid JSON")


def normalize(data):
    """The value a reader will get back after `data` is written as JSON. Refuses what cannot be re-read."""
    try:
        raw = json.dumps(data, default=str, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as e:
        raise FormatError(f"cannot be written as JSON: {e}")
    return strict_json(raw)[0]


# ------------------------------------------------------------------------------------------------ entries
Entry = namedtuple("Entry", "version entry body signature entry_hash")   # body = the signed bytes

_V2_TAIL = re.compile(rb', "v": 2(, "signature": "([A-Za-z0-9+/]{86}==)", "entry_hash": "([0-9a-f]{64})"\})\Z')
_V2_KEYS = {"data", "prev_hash", "signed_at", "type", "v", "signature", "entry_hash"}
_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?\+00:00\Z", re.A)
_HASH = re.compile(r"[0-9a-f]{64}\Z", re.A)


def is_hash(s):
    return isinstance(s, str) and bool(_HASH.match(s))


def parse_entry(line):
    """Strictly parse one line (bytes, no newline) and check its entry_hash. Does NOT check the signature."""
    e, odd = strict_json(line)
    if not isinstance(e, dict):
        raise FormatError("not a JSON object")
    sig_txt, entry_hash = e.get("signature"), e.get("entry_hash")
    if not isinstance(sig_txt, str) or not isinstance(entry_hash, str):
        raise FormatError("missing signature or entry_hash")
    sig = b64_strict(sig_txt, 64, "signature")
    if not isinstance(e.get("prev_hash"), str):
        raise FormatError("prev_hash is missing or not a string")
    if "v" in e:
        # The version is stated inside the signed bytes. It is read, never guessed.
        if type(e["v"]) is not int or e["v"] != FORMAT_VERSION:
            raise FormatError(f"unsupported format version {ascii(e['v'])[:20]}")
        m = _V2_TAIL.search(line)
        if not m or set(e) != _V2_KEYS:
            raise FormatError("version 2 entry does not have the exact version 2 layout")
        if any(t in ("NaN", "Infinity", "-Infinity") for t in odd):
            raise FormatError("NaN and Infinity are not valid JSON")
        if not isinstance(e["type"], str) or not e["type"]:
            raise FormatError("type is missing or not a string")
        if e["prev_hash"] != GENESIS and not is_hash(e["prev_hash"]):
            raise FormatError("prev_hash is not a SHA-256 hex digest")
        if not isinstance(e["signed_at"], str) or not _TIME.match(e["signed_at"]):
            raise FormatError("signed_at is not a UTC timestamp")
        version, body = 2, line[:m.start(1)] + b"}"
    else:
        # v1 signs a re-serialization, so the only number spellings allowed are the ones it would produce.
        if any(t not in ("NaN", "Infinity", "-Infinity") for t in odd):
            raise FormatError(f"number {odd[0][:40]} is not spelled canonically")
        version = 1
        try:
            body = json.dumps({k: v for k, v in e.items() if k not in ("signature", "entry_hash")},
                              sort_keys=True).encode("ascii")
        except (ValueError, RecursionError):
            raise FormatError("cannot be re-serialized")
    if hashlib.sha256(body + sig_txt.encode()).hexdigest() != entry_hash:
        raise FormatError("entry_hash mismatch: log tampered")
    return Entry(version, e, body, sig, entry_hash)


def seal(seed, etype, data, prev_hash, signed_at=None):
    """Build and sign one version 2 entry. Returns (line bytes without newline, entry dict)."""
    if not isinstance(etype, str) or not etype:
        raise FormatError("event type must be a non-empty string")
    body = json.dumps({"data": normalize(data), "prev_hash": prev_hash, "type": etype, "v": FORMAT_VERSION,
                       "signed_at": signed_at or datetime.now(timezone.utc).isoformat()}, sort_keys=True).encode("ascii")
    sig = base64.b64encode(ed_sign(seed, body)).decode()
    entry_hash = hashlib.sha256(body + sig.encode()).hexdigest()
    line = body[:-1] + f', "signature": "{sig}", "entry_hash": "{entry_hash}"}}'.encode()
    return line, parse_entry(line).entry      # parsing back proves a reader accepts exactly these bytes


class Chain:
    """Incremental verifier: feed() it each line in order. With pub=None only hashes and links are checked."""

    def __init__(self, pub=None, prev=GENESIS):
        self.pub = None if pub is None else check_pubkey(pub)
        self.head, self.count, self.handover = prev, 0, None

    def feed(self, line):
        i = self.count
        try:
            x = parse_entry(line)
        except FormatError as e:
            raise FormatError(f"entry {i} is not valid JSON (corrupt or partial write)" if str(e) == "not valid JSON"
                              else f"entry {i}: {e}")
        if x.entry["prev_hash"] != self.head:
            raise FormatError(f"chain broken at entry {i}: prev_hash mismatch")
        if self.pub is not None and not ed_verify(self.pub, x.body, x.signature):
            raise FormatError(f"invalid signature at entry {i}: forged, corrupted, or signed by another key")
        if self.handover is not None:
            raise FormatError(f"entry {i} was added after the segment was closed by a key handover")
        if x.version >= 2:
            if x.entry["type"] == HANDOVER:
                self.handover = self._handover(x, i)
            elif x.entry["type"] == ROTATION and i != 0:
                raise FormatError(f"entry {i}: key_rotation is only valid as the first entry")
        self.head, self.count = x.entry_hash, i + 1
        return x

    def _handover(self, x, i):
        d = x.entry["data"]
        if not isinstance(d, dict) or set(d) != {"old_pubkey", "new_pubkey"}:
            raise FormatError(f"entry {i}: malformed key handover")
        old, new = (check_pubkey(b64_strict(d[k], 32, k)) for k in ("old_pubkey", "new_pubkey"))
        if old == new or (self.pub is not None and old != self.pub):
            raise FormatError(f"entry {i}: key handover names the wrong old key")
        return new


Report = namedtuple("Report", "ok reason count head handover good_bytes")


def iter_lines(f):
    """Yield (line, end_offset) from a binary file. LF ends a line; one CR before it is dropped; blanks are skipped."""
    pos = 0
    for raw in f:
        pos += len(raw)
        line = raw[:-1] if raw.endswith(b"\n") else raw
        if line.endswith(b"\r"):
            line = line[:-1]
        if line.strip(b" \t\r"):
            yield line, pos


def scan_lines(lines, pub=None, on_entry=None):
    """Verify an iterable of (line, end_offset). Never raises on bad log content."""
    try:
        chain = Chain(pub)
    except FormatError as e:
        return Report(False, str(e), 0, None, None, 0)
    good = 0
    for line, end in lines:
        try:
            x = chain.feed(line)
        except FormatError as e:
            return Report(False, str(e), chain.count, chain.head, None, good)
        good = end
        if on_entry is not None:
            on_entry(chain.count - 1, x)
    if not chain.count:
        return Report(False, "log is empty", 0, None, None, 0)
    return Report(True, None, chain.count, chain.head, chain.handover, good)


def scan(path, pub=None, on_entry=None):
    try:
        with open(path, "rb") as f:
            return scan_lines(iter_lines(f), pub, on_entry)
    except FileNotFoundError:
        return Report(False, "log does not exist", 0, None, None, 0)
    except OSError as e:
        return Report(False, f"log cannot be read: {type(e).__name__}", 0, None, None, 0)


def entry_line(entry):
    """The stored line for an entry given as a dict, or a raw line passed through."""
    if isinstance(entry, str):
        return entry.strip().encode("utf-8", "surrogatepass")
    if isinstance(entry, (bytes, bytearray)):
        return bytes(entry).strip()
    if not isinstance(entry, dict):
        raise FormatError("not an entry")
    try:
        body = json.dumps({k: v for k, v in entry.items() if k not in ("signature", "entry_hash")}, sort_keys=True)
        tail = json.dumps({k: entry[k] for k in ("signature", "entry_hash")})
    except (KeyError, TypeError, ValueError, RecursionError):
        raise FormatError("not a signed entry")
    return (body[:-1] + ", " + tail[1:]).encode("ascii")


def check_entry(entry, pub):
    """Verify one entry on its own (hash and signature, not its place in a log). Returns an Entry."""
    x = parse_entry(entry_line(entry))
    if not ed_verify(check_pubkey(pub), x.body, x.signature):
        raise FormatError("invalid signature: forged, or signed by another key")
    return x


# ------------------------------------------------------------------------------------------------ commitments
# A plain SHA-256 of a short value (a PIN, a yes/no, a common password) can be found by guessing. A commitment
# is HMAC-SHA256 under a key only the signer can derive, with a fresh nonce, so equal values look unrelated and
# guesses cannot be tested. The signer can later hand out the opening key of ONE commitment, which lets anyone
# check that one value and reveals nothing about the others or about the signing key.
_COMMIT = re.compile(r"hmac-sha256:([0-9a-f]{32}):([0-9a-f]{64})\Z", re.A)


def value_bytes(x):
    """Deterministic bytes for any value: bytes as they are, text as UTF-8, everything else as sorted JSON."""
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    if isinstance(x, str):
        return x.encode("utf-8", "surrogatepass")
    try:
        try:
            text = json.dumps(x, sort_keys=True, default=str, ensure_ascii=False)
        except TypeError:                # keys of mixed types cannot be sorted until they are written as text
            text = json.dumps(json.loads(json.dumps(x, default=str)), sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        text = repr(x)
    return text.encode("utf-8", "surrogatepass")


def _tagged(x):
    return (b"b" if isinstance(x, (bytes, bytearray)) else b"t" if isinstance(x, str) else b"j") + value_bytes(x)


def commitment_root(seed):
    return hmac.new(seed, b"agentproof/commitment-root/1", hashlib.sha256).digest()


def _opening(root, nonce, role):
    return hmac.new(root, b"agentproof/opening/1\0" + nonce + role.encode(), hashlib.sha256).digest()


def _commit_mac(opening, role, value):
    return hmac.new(opening, b"agentproof/commitment/1\0" + role.encode() + b"\0" + _tagged(value), hashlib.sha256).hexdigest()


def commit(root, role, value):
    nonce = os.urandom(16)
    return f"hmac-sha256:{nonce.hex()}:{_commit_mac(_opening(root, nonce, role), role, value)}"


def open_commitment(root, role, commitment):
    """The hex key that lets someone else check this one commitment."""
    m = _COMMIT.match(commitment) if isinstance(commitment, str) else None
    if not m:
        raise FormatError("not a commitment")
    return _opening(root, bytes.fromhex(m.group(1)), role).hex()


def check_commitment(commitment, role, value, opening):
    m = _COMMIT.match(commitment) if isinstance(commitment, str) else None
    # The key length is fixed: HMAC pads short keys, so two lengths could otherwise open one commitment.
    if not m or not is_hash(opening):
        return False
    return hmac.compare_digest(_commit_mac(bytes.fromhex(opening), role, value), m.group(2))


# ------------------------------------------------------------------------------------------------ files
try:
    import fcntl as _fcntl
    _msvcrt = None
except ImportError:
    _fcntl = None
    import msvcrt as _msvcrt


class LockTimeout(FormatError):
    pass


class FileLock:
    """Exclusive lock between processes and threads. Same lock file and byte as earlier releases."""

    def __init__(self, path, timeout=120.0):
        self.path, self.timeout, self._f = str(path), timeout, None

    def __enter__(self):
        deadline, wait = time.monotonic() + self.timeout, 0.001
        while True:
            try:
                if self._f is None:
                    self._f = open(self.path, "a+b")
                if _fcntl:
                    _fcntl.flock(self._f, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                else:
                    self._f.seek(0)
                    _msvcrt.locking(self._f.fileno(), _msvcrt.LK_NBLCK, 1)
                return self
            except OSError as e:
                if self._f is None and not isinstance(e, PermissionError):
                    raise
                if time.monotonic() > deadline:
                    if self._f is not None:
                        self._f.close()
                        self._f = None
                    raise LockTimeout(f"could not lock {self.path} within {self.timeout:g}s")
                time.sleep(wait * (0.5 + random.random()))
                wait = min(wait * 1.5, 0.025)

    def __exit__(self, *exc):
        try:
            if _fcntl:
                _fcntl.flock(self._f, _fcntl.LOCK_UN)
            else:
                self._f.seek(0)
                _msvcrt.locking(self._f.fileno(), _msvcrt.LK_UNLCK, 1)
        finally:
            self._f.close()
            self._f = None


def lock_for(log_path, timeout=120.0):
    """The lock guarding a log. Resolves links first, so two names for one log share one lock."""
    return FileLock(os.path.realpath(str(log_path)) + ".lock", timeout)


def last_line(path):
    """(last non-blank line, whether the file ends in a newline) without reading the whole file."""
    try:
        f = open(path, "rb")
    except FileNotFoundError:
        return b"", True
    with f:
        size = pos = f.seek(0, os.SEEK_END)
        if not size:
            return b"", True
        f.seek(size - 1)
        ends = f.read(1) == b"\n"
        step, buf = 4096, b""
        while pos > 0:
            take = min(step, pos)
            pos -= take
            f.seek(pos)
            buf = f.read(take) + buf
            body = buf.rstrip(b" \t\r\n")
            cut = body.rfind(b"\n")
            if cut != -1:
                return body[cut + 1:], ends
            step *= 2
        return buf.rstrip(b" \t\r\n"), ends


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _durable_append(path, data):
    """Append and fsync. If anything goes wrong part-way, the file is put back to its old length."""
    fresh = not os.path.exists(path)
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o644)
    try:
        size = os.fstat(fd).st_size
        try:
            _write_all(fd, data)
            os.fsync(fd)
        except BaseException:
            os.ftruncate(fd, size)
            raise
    finally:
        os.close(fd)
    if fresh and _fcntl:
        d = os.open(os.path.dirname(os.path.abspath(str(path))), os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)


def append_locked(path, seed, etype, data, check_key=True):
    """Append one entry. The caller holds lock_for(path)."""
    tail, ends = last_line(path)
    prev = GENESIS
    if tail:
        try:
            x = parse_entry(tail)
        except FormatError as e:
            raise FormatError(f"log {path} has a corrupt or incomplete final line ({e}). Nothing was written. "
                              f"Run `agentproof recover` to set the damaged tail aside.")
        if x.version >= 2 and x.entry["type"] == HANDOVER:
            raise FormatError(f"log {path} was closed by a key handover; write to the new log")
        if check_key and not ed_verify(ed_pub(seed), x.body, x.signature):
            raise FormatError(f"log {path} was signed by a different key; appending would make it unverifiable")
        prev = x.entry_hash
    line, entry = seal(seed, etype, data, prev)
    # A complete last line that only lost its newline is repaired by writing the newline first.
    _durable_append(path, (b"" if ends else b"\n") + line + b"\n")
    return entry


def append(path, seed, etype, data, timeout=120.0, check_key=True):
    if etype in RESERVED_TYPES:
        raise FormatError(f"event type {etype!r} is reserved")
    with lock_for(path, timeout):
        return append_locked(path, seed, etype, data, check_key)


def recover_locked(path, seed):
    """Set a torn final line aside and record it. The caller holds lock_for(path). See core.recover_log."""
    path = str(path)
    rep = scan(path, ed_pub(seed))
    if rep.ok:
        return None
    if not os.path.isfile(path) or not os.path.getsize(path):
        raise FormatError(f"{path}: {rep.reason}")
    with open(path, "rb") as f:
        f.seek(rep.good_bytes)
        damaged = f.read()
    tail = damaged.strip(b" \t\r\n")
    torn = b"\n" not in tail
    if torn:
        try:
            strict_json(tail)
            torn = False                    # a complete line that fails is not a torn write
        except FormatError:
            pass
    if not torn:
        raise FormatError(f"{path}: {rep.reason}. This is not a torn final line, so it was left untouched")
    aside = f"{path}.damaged-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}"
    with open(aside, "xb") as f:
        f.write(damaged)
        f.flush()
        os.fsync(f.fileno())
    with open(path, "r+b") as f:
        f.truncate(rep.good_bytes)
        f.flush()
        os.fsync(f.fileno())
    return append_locked(path, seed, RECOVERED, {
        "damaged_bytes": len(damaged), "damaged_sha256": hashlib.sha256(damaged).hexdigest(),
        "preserved_as": os.path.basename(aside)})["data"]


def atomic_write(path, data):
    """Replace a file so that a reader sees the old content or the new content, never a mix."""
    tmp = f"{path}.tmp-{os.getpid()}-{random.randrange(1 << 48):x}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
    try:
        try:
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        for i in range(50):
            try:
                os.replace(tmp, str(path))
                return
            except PermissionError:          # Windows, while another process has the file open
                if i == 49:
                    raise
                time.sleep(0.02)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
# <<< end of agentproof/_format.py


# ----------------------------------------------------------------------------------------------- eval chain
CHAIN, PUBFILE = "exam_chain.jsonl", "pubkey.txt"


def home() -> Path:
    p = Path(os.environ.get("AGENTPROOF_HOME") or "~/.agentproof").expanduser()
    p.mkdir(parents=True, exist_ok=True)
    return p


def _new_keyfile(kf: Path):
    """Write the key to a private temporary file, then rename it, so no one ever reads half a key."""
    raw = os.urandom(32)
    tmp = kf.with_name(f"{kf.name}.tmp-{os.getpid()}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"secret": list(raw), "created": datetime.now(timezone.utc).isoformat(),
                   "note": "AgentProof signing key. Keep it secret. Share only the public key."}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(str(tmp), str(kf))
    print(f"created a new signing key at {kf} (keep it secret; back it up)", file=sys.stderr)


def load_key() -> bytes:
    """AGENTPROOF_SIGNING_KEY (base64) > AGENTPROOF_KEYFILE > ~/.agentproof/key.json (created on first use, mode 600)."""
    b64 = os.environ.get("AGENTPROOF_SIGNING_KEY")
    if b64:
        try:
            return b64_strict(b64.strip(), 32, "AGENTPROOF_SIGNING_KEY")
        except FormatError as e:
            raise SystemExit(str(e))
    kf = Path(os.environ.get("AGENTPROOF_KEYFILE") or home() / "key.json").expanduser()
    if not kf.exists():
        kf.parent.mkdir(parents=True, exist_ok=True)
        with lock_for(kf):
            if not kf.exists():              # another process may have made it while this one waited
                _new_keyfile(kf)
    try:
        data = json.loads(kf.read_text())
        secret = data["secret"] if isinstance(data, dict) else data
        if not isinstance(secret, list) or len(secret) != 32 or not all(type(x) is int and 0 <= x < 256 for x in secret):
            raise ValueError
        return bytes(secret)
    except (OSError, ValueError, KeyError):
        raise SystemExit(f"{kf} is not a readable AgentProof key file")


def _value(v: str):
    """Integers stay integers; everything else is a string (floats are stored as text so every verifier agrees)."""
    try:
        return int(v)
    except ValueError:
        return v


def _sha256_file(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _numbered(lines):
    return ((l, 0) for l in lines if l.strip(b" \t\r"))


def verify_lines(lines, pub: bytes):
    """(ok, message) for a list of lines (text or bytes)."""
    raw = [l if isinstance(l, bytes) else l.encode("utf-8", "surrogatepass") for l in lines]
    rep = scan_lines(_numbered(raw), pub)
    return (True, f"{rep.count} entries verified, chain intact") if rep.ok else (False, rep.reason)


def cmd_sign(a):
    if a.type in RESERVED_TYPES:
        raise SystemExit(f"--type {a.type} is reserved")
    d = Path(a.dir)
    d.mkdir(parents=True, exist_ok=True)
    data = {"claim": a.claim}
    if a.model:
        data["model"] = a.model
    for kv in a.field or []:
        if "=" not in kv:
            raise SystemExit(f"--field needs key=value, got {kv!r}")
        k, v = kv.split("=", 1)
        data[k.strip()] = _value(v.strip())
    for fp in a.file or []:
        data.setdefault("files_sha256", {})[Path(fp).name] = _sha256_file(fp)
    key = load_key()
    pub = ed_pub(key)
    pub_b64 = base64.b64encode(pub).decode()
    chain, pf = d / CHAIN, d / PUBFILE
    # Everything from reading the chain to writing pubkey.txt happens under one lock.
    with lock_for(chain):
        if pf.exists() and pf.read_text().strip() != pub_b64:
            raise SystemExit(f"{pf} holds a different public key. Use the key that started this chain "
                             f"(AGENTPROOF_KEYFILE=...) or sign into a new directory.")
        n = 0
        if chain.exists() and chain.stat().st_size:
            rep = scan(chain, pub)
            if not rep.ok:
                raise SystemExit(f"refusing to extend a broken chain: {rep.reason}")
            n = rep.count
        entry = append_locked(chain, key, a.type, data)
        if not pf.exists():
            atomic_write(pf, (pub_b64 + "\n").encode())
    print(f"signed entry {n + 1} into {chain}  (entry_hash {entry['entry_hash'][:16]}...)")
    print(f"public key: {pub_b64}")
    print(f"next: upload {CHAIN} and {PUBFILE} to the root of your Hugging Face model repo, then run:  "
          f"{_self_cmd()} badge OWNER/REPO")


def _self_cmd() -> str:
    n = Path(sys.argv[0]).name
    return f"python {n}" if n.endswith(".py") else "agentproof-eval"


def cmd_verify(a):
    d = Path(a.dir)
    try:
        pub = check_pubkey(b64_strict(a.pubkey.strip() if a.pubkey else (d / PUBFILE).read_text().strip(), 32, "public key"))
    except (OSError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)
    rep = scan(d / CHAIN, pub)
    ok, why = rep.ok, rep.reason
    if ok and a.expect_count is not None and rep.count != a.expect_count:
        ok, why = False, f"expected {a.expect_count} entries, found {rep.count}: entries were removed or added"
    if ok and a.expect_head and rep.head != a.expect_head:
        ok, why = False, f"expected the last entry_hash to be {a.expect_head}, found {rep.head}"
    if ok:
        why = f"{rep.count} entries verified, chain intact; head {rep.head}"
        if a.expect_count is None and not a.expect_head:
            why += " (removal of the newest entries cannot be ruled out without --expect-head or --expect-count)"
    print(("OK: " if ok else "FAIL: ") + why)
    sys.exit(0 if ok else 1)


def cmd_badge(a):
    repo = a.repo.strip()
    url = f"https://agentproofchain.com/verify-model/?repo={repo}"
    print("Paste this into your model card (README.md):\n")
    print(f"[![Eval results signed with AgentProof](https://img.shields.io/badge/eval_results-signed_%E2%9C%93-1f5fbf)]({url})")
    print(f"\nAnyone can check every signature in their browser at: {url}")


def main():
    import argparse
    ap = argparse.ArgumentParser(prog=_self_cmd().replace("python ", ""), description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version=f"agentproof-eval {VERSION} ({BACKEND})")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign", help="append one signed result to DIR/exam_chain.jsonl")
    s.add_argument("--claim", required=True, help='what was measured, e.g. "My-7B on HumanEval, pass@1"')
    s.add_argument("--model", help="model repo or name")
    s.add_argument("--field", action="append", metavar="KEY=VALUE", help="a result field; repeatable (right=91 n=150 ...)")
    s.add_argument("--file", action="append", metavar="PATH", help="record a file's SHA-256 (exam set, outputs); repeatable")
    s.add_argument("--type", default="model.exam_result")
    s.add_argument("--dir", default=".", help="folder holding exam_chain.jsonl and pubkey.txt (default: .)")
    s.set_defaults(fn=cmd_sign)
    v = sub.add_parser("verify", help="verify DIR/exam_chain.jsonl against DIR/pubkey.txt")
    v.add_argument("--dir", default=".")
    v.add_argument("--pubkey", help="check against this base64 key instead of pubkey.txt")
    v.add_argument("--expect-head", metavar="HASH", help="fail unless the last entry has this entry_hash")
    v.add_argument("--expect-count", metavar="N", type=int, help="fail unless there are exactly N entries")
    v.set_defaults(fn=cmd_verify)
    b = sub.add_parser("badge", help="print a model-card badge that links to the browser verifier")
    b.add_argument("repo", help="OWNER/REPO on Hugging Face")
    b.set_defaults(fn=cmd_badge)
    a = ap.parse_args()
    try:
        a.fn(a)
    except (OSError, FormatError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
