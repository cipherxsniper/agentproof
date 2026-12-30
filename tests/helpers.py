"""Shared test helpers. The attacker helpers build raw log lines by hand, on purpose: they must not depend
on the library under test to produce the malicious input."""
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentproof import export_public_key, generate_key

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def keypair():
    raw, _ = generate_key()
    return raw, base64.b64decode(export_public_key(signing_key=raw))


def b64(b):
    return base64.b64encode(b).decode()


def v1_line(raw, etype, data, prev="genesis", signed_at="2026-01-01T00:00:00+00:00", **extra):
    """One v1 line exactly as commit 070154b wrote it. Returns (line, entry_hash)."""
    e = {"type": etype, "data": data, "prev_hash": prev, "signed_at": signed_at, **extra}
    msg = json.dumps(e, sort_keys=True, default=str).encode()
    sig = b64(Ed25519PrivateKey.from_private_bytes(raw).sign(msg))
    e["signature"] = sig
    e["entry_hash"] = hashlib.sha256(msg + sig.encode()).hexdigest()
    return json.dumps(e, default=str), e["entry_hash"]


def raw_v2_line(raw, body_text):
    """Sign an arbitrary byte string as a v2 body (body_text ends with '}'). For attacks and vectors."""
    msg = body_text.encode("utf-8") if isinstance(body_text, str) else body_text
    sig = b64(Ed25519PrivateKey.from_private_bytes(raw).sign(msg))
    eh = hashlib.sha256(msg + sig.encode()).hexdigest()
    return msg[:-1] + f', "signature": "{sig}", "entry_hash": "{eh}"}}'.encode(), eh


def v2_body(etype="step", data=None, prev="genesis", signed_at="2026-01-01T00:00:00+00:00"):
    return json.dumps({"data": {} if data is None else data, "prev_hash": prev, "signed_at": signed_at,
                       "type": etype, "v": 2}, sort_keys=True)


def lines_of(path):
    return Path(path).read_bytes().split(b"\n")[:-1]


def entries_of(path):
    return [json.loads(x) for x in lines_of(path) if x.strip()]
