#!/usr/bin/env python3
"""agentproof_eval.py -- sign your model's eval results so anyone can verify them in one click.

One file, no dependencies (uses the `cryptography` package when installed, otherwise built-in pure-Python Ed25519).

  pip install agentproof-eval   (or download the single file; both work the same)

  python3 agentproof_eval.py sign --claim "My-7B on HumanEval pass@1" --model me/my-7b --field right=118 --field n=164 --file humaneval.jsonl
  python3 agentproof_eval.py verify            check ./exam_chain.jsonl against ./pubkey.txt
  python3 agentproof_eval.py badge me/my-7b    print a model-card badge linking to the browser verifier

Each `sign` appends one entry to exam_chain.jsonl (Ed25519 signature + SHA-256 hash chain) and writes pubkey.txt.
Upload both files to your Hugging Face model repo; https://agentproofchain.com/verify-model/?repo=OWNER/REPO then
checks every entry in the reader's browser. Sign failed runs too: a chain that shows rejected attempts is worth more.

What it proves: these results were signed by this key, in this order, and nothing was changed, inserted, reordered
or removed from before the newest entry afterwards (dropping the newest entries shows in your repo's history). What it does not prove: that the eval was run honestly. Publish your scripts so others can re-run it.
Key: ~/.agentproof/key.json (or AGENTPROOF_KEYFILE / AGENTPROOF_SIGNING_KEY). Never share or upload it.
https://agentproofchain.com  MIT License, (c) 2026 Thomas Lee Harvey
"""
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.1.1"

# ----------------------------------------------------------------------------------------------- Ed25519
try:  # fast path
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives import serialization

    def ed_pub(sk: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def ed_sign(sk: bytes, m: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(sk).sign(m)

    def ed_verify(pk: bytes, m: bytes, sig: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(pk).verify(sig, m)
            return True
        except (InvalidSignature, ValueError):
            return False
    BACKEND = "cryptography"
except ImportError:  # RFC 8032 reference implementation, pure Python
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

    def _mul(s, P):
        Q = (0, 1, 1, 0)
        while s > 0:
            if s & 1:
                Q = _add(Q, P)
            P = _add(P, P)
            s >>= 1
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
        if (x & 1) != sign:
            x = _p - x
        return x

    _gy = 4 * _inv(5) % _p
    _gx = _recover_x(_gy, 0)
    _G = (_gx, _gy, 1, _gx * _gy % _p)

    def _compress(P):
        X, Y, Z, _ = P
        zi = _inv(Z)
        x, y = X * zi % _p, Y * zi % _p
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
        a &= (1 << 254) - 8
        a |= 1 << 254
        return a, h[32:]

    def ed_pub(sk: bytes) -> bytes:
        return _compress(_mul(_expand(sk)[0], _G))

    def ed_sign(sk: bytes, m: bytes) -> bytes:
        a, prefix = _expand(sk)
        A = _compress(_mul(a, _G))
        r = int.from_bytes(hashlib.sha512(prefix + m).digest(), "little") % _L
        R = _compress(_mul(r, _G))
        h = int.from_bytes(hashlib.sha512(R + A + m).digest(), "little") % _L
        return R + int.to_bytes((r + h * a) % _L, 32, "little")

    def ed_verify(pk: bytes, m: bytes, sig: bytes) -> bool:
        if len(pk) != 32 or len(sig) != 64:
            return False
        A, R = _decompress(pk), _decompress(sig[:32])
        if A is None or R is None:
            return False
        s = int.from_bytes(sig[32:], "little")
        if s >= _L:
            return False
        h = int.from_bytes(hashlib.sha512(sig[:32] + pk + m).digest(), "little") % _L
        P, Q = _mul(s, _G), _add(R, _mul(h, A))
        return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0
    BACKEND = "pure-python"


# ----------------------------------------------------------------------------------------------- eval chain
CHAIN, PUBFILE = "exam_chain.jsonl", "pubkey.txt"


def home() -> Path:
    p = Path(os.environ.get("AGENTPROOF_HOME") or "~/.agentproof").expanduser()
    p.mkdir(parents=True, exist_ok=True)
    return p


def load_key() -> bytes:
    """AGENTPROOF_SIGNING_KEY (base64) > AGENTPROOF_KEYFILE > ~/.agentproof/key.json (created on first use, mode 600)."""
    b64 = os.environ.get("AGENTPROOF_SIGNING_KEY")
    if b64:
        raw = base64.b64decode(b64)
    else:
        kf = Path(os.environ.get("AGENTPROOF_KEYFILE") or home() / "key.json").expanduser()
        if not kf.exists():
            raw = os.urandom(32)
            fd = os.open(str(kf), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"secret": list(raw), "created": datetime.now(timezone.utc).isoformat(),
                           "note": "AgentProof signing key. Keep it secret. Share only the public key."}, f)
            print(f"created a new signing key at {kf} (keep it secret; back it up)", file=sys.stderr)
        data = json.loads(kf.read_text())
        raw = bytes(data["secret"]) if isinstance(data, dict) else bytes(data)
    if len(raw) != 32:
        raise SystemExit(f"signing key is {len(raw)} bytes, expected 32")
    return raw


def canonical(entry: dict) -> bytes:
    # Round-trip through JSON once (no key sorting yet) so a dict with
    # non-string keys (e.g. ints) is already the plain-string form a
    # verifier will read back off disk, before sorting for the signed
    # message -- otherwise sorting by original key type at sign time can
    # disagree with sorting by string at verify time and change the signed
    # bytes even though nothing was tampered with.
    canon = json.loads(json.dumps(entry, default=str))
    return json.dumps(canon, sort_keys=True, default=str).encode()


def _reject_duplicate_keys(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise ValueError(f"duplicate key {k!r}")
        seen.add(k)
    return dict(pairs)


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


def verify_lines(lines, pub: bytes):
    expected, n = "genesis", 0
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            e = json.loads(line, object_pairs_hook=_reject_duplicate_keys)
        except json.JSONDecodeError:
            return False, f"entry {i + 1} is not valid JSON"
        except ValueError as exc:
            return False, f"entry {i + 1} contains duplicate JSON keys ({exc}) -- rejected as ambiguous, possibly tampered"
        if not isinstance(e, dict):
            return False, f"entry {i + 1} is not a JSON object (got {type(e).__name__}) -- rejected"
        if e.get("prev_hash") != expected:
            return False, f"entry {i + 1}: prev_hash does not match the entry before it"
        sig, eh = e.get("signature"), e.get("entry_hash")
        if not isinstance(sig, str) or not isinstance(eh, str):
            return False, f"entry {i + 1} is missing signature or entry_hash"
        msg = canonical({k: v for k, v in e.items() if k not in ("signature", "entry_hash")})
        if hashlib.sha256(msg + sig.encode()).hexdigest() != eh:
            return False, f"entry {i + 1} was changed after signing"
        try:
            ok = ed_verify(pub, msg, base64.b64decode(sig, validate=True))
        except Exception:
            ok = False
        if not ok:
            return False, f"entry {i + 1} has an invalid signature for this key"
        expected, n = eh, n + 1
    return (True, f"{n} entries verified, chain intact") if n else (False, "chain is empty")


def cmd_sign(a):
    d = Path(a.dir)
    d.mkdir(parents=True, exist_ok=True)
    key = load_key()
    pub_b64 = base64.b64encode(ed_pub(key)).decode()
    pf = d / PUBFILE
    if pf.exists() and pf.read_text().strip() != pub_b64:
        raise SystemExit(f"{pf} holds a different public key. Use the key that started this chain "
                         f"(AGENTPROOF_KEYFILE=...) or sign into a new directory.")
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
    chain = d / CHAIN
    lines = chain.read_text().splitlines() if chain.exists() else []
    if lines:
        ok, why = verify_lines(lines, ed_pub(key))
        if not ok:
            raise SystemExit(f"refusing to extend a broken chain: {why}")
        prev = json.loads([l for l in lines if l.strip()][-1])["entry_hash"]
    else:
        prev = "genesis"
    entry = {"type": a.type, "data": data, "prev_hash": prev, "signed_at": datetime.now(timezone.utc).isoformat()}
    msg = canonical(entry)
    sig = base64.b64encode(ed_sign(key, msg)).decode()
    entry["signature"] = sig
    entry["entry_hash"] = hashlib.sha256(msg + sig.encode()).hexdigest()
    with open(chain, "a") as f:
        f.write(json.dumps(entry, default=str) + "\n")
    pf.write_text(pub_b64 + "\n")
    n = len([l for l in lines if l.strip()]) + 1
    print(f"signed entry {n} into {chain}  (entry_hash {entry['entry_hash'][:16]}...)")
    print(f"public key: {pub_b64}")
    print(f"next: upload {CHAIN} and {PUBFILE} to the root of your Hugging Face model repo, then run:  "
          f"{_self_cmd()} badge OWNER/REPO")


def _self_cmd() -> str:
    n = Path(sys.argv[0]).name
    return f"python {n}" if n.endswith(".py") else "agentproof-eval"


def cmd_verify(a):
    d = Path(a.dir)
    pub = base64.b64decode((d / PUBFILE).read_text().strip()) if not a.pubkey else base64.b64decode(a.pubkey)
    ok, why = verify_lines((d / CHAIN).read_text().splitlines(), pub)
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
    v.set_defaults(fn=cmd_verify)
    b = sub.add_parser("badge", help="print a model-card badge that links to the browser verifier")
    b.add_argument("repo", help="OWNER/REPO on Hugging Face")
    b.set_defaults(fn=cmd_badge)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
